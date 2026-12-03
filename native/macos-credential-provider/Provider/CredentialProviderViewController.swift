import AppKit
import AuthenticationServices

private enum ProviderOperation {
    case list(services: [ServiceIdentifier])
    case credential(itemID: String, services: [ServiceIdentifier])
}

final class CredentialProviderViewController: ASCredentialProviderViewController {
    private static let hostBundleIdentifier = "net.gnehs.bearwarden"
    private static let launchPollAttempts = 30
    private static let launchPollInterval: Duration = .milliseconds(500)

    private let client = ProviderClient()
    private let pickerView = CredentialPickerView()
    private var retryOperation: ProviderOperation?
    private var activeTask: Task<Void, Never>?
    private var isFinished = false

    override func loadView() {
        pickerView.onCancel = { [weak self] in self?.cancel(.userCanceled) }
        pickerView.onRetry = { [weak self] in self?.retry() }
        pickerView.onOpenBearWarden = { [weak self] in self?.openBearWarden() }
        pickerView.onChoose = { [weak self] item in self?.choose(item) }
        view = pickerView
        preferredContentSize = NSSize(width: 420, height: 340)
    }

    override func prepareCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        pickerView.setTitle(for: serviceIdentifiers.first)
        start(.list(services: ServiceIdentifier.requestable(serviceIdentifiers)), retryable: true)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        pickerView.setTitle(for: nil)
        guard let operation = Self.credentialOperation(for: credentialRequest) else {
            pickerView.render(.failed(.notFound))
            return
        }
        start(operation, retryable: true)
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        guard let client, case let .credential(itemID, services) = Self.credentialOperation(for: credentialRequest) else {
            cancel(.credentialIdentityNotFound)
            return
        }
        activeTask = Task { [weak self] in
            do throws(ProviderFailure) {
                let credential = try await client.credential(itemID: itemID, services: services)
                self?.complete(with: credential)
            } catch {
                switch error {
                case .server(.notFound):
                    self?.cancel(.credentialIdentityNotFound)
                case .server(.locked), .server(.repromptRequired), .notRunning, .timedOut, .transport:
                    self?.cancel(.userInteractionRequired)
                case .server(.invalidRequest), .server(.unavailable), .malformedResponse:
                    self?.cancel(.failed)
                }
            }
        }
    }

    private static func credentialOperation(for request: any ASCredentialRequest) -> ProviderOperation? {
        guard let identity = request.credentialIdentity as? ASPasswordCredentialIdentity,
              let itemID = identity.recordIdentifier,
              let service = ServiceIdentifier(identity.serviceIdentifier) else { return nil }
        return .credential(itemID: itemID, services: [service])
    }

    private func retry() {
        guard let retryOperation else { return }
        start(retryOperation, retryable: true)
    }

    private func choose(_ item: ListedItem) {
        guard case let .list(services) = retryOperation else { return }
        start(.credential(itemID: item.id, services: services), retryable: false)
    }

    private func openBearWarden() {
        guard let applicationURL = NSWorkspace.shared.urlForApplication(
            withBundleIdentifier: Self.hostBundleIdentifier
        ) else {
            pickerView.render(.failed(.openFailed))
            return
        }
        activeTask?.cancel()
        pickerView.render(.loading)
        NSWorkspace.shared.openApplication(at: applicationURL, configuration: NSWorkspace.OpenConfiguration()) { [weak self] _, error in
            let launched = error == nil
            Task { @MainActor [weak self] in
                guard let self, !self.isFinished else { return }
                guard launched, let retryOperation = self.retryOperation else {
                    self.pickerView.render(.failed(.openFailed))
                    return
                }
                self.start(retryOperation, retryable: true, attempts: Self.launchPollAttempts)
            }
        }
    }

    private func start(_ operation: ProviderOperation, retryable: Bool, attempts: Int = 1) {
        guard !isFinished else { return }
        if retryable { retryOperation = operation }
        activeTask?.cancel()
        pickerView.render(.loading)
        guard let client else {
            pickerView.render(.failed(.generic))
            return
        }
        activeTask = Task { [weak self] in
            for attempt in 1...attempts {
                let screen = await self?.perform(operation, client: client)
                guard let self, !Task.isCancelled, !self.isFinished else { return }
                if screen == .notRunning, attempt < attempts {
                    try? await Task.sleep(for: Self.launchPollInterval)
                    continue
                }
                if let screen { self.pickerView.render(screen) }
                return
            }
        }
    }

    /// Returns the screen to show, or nil once the request has been completed.
    private func perform(_ operation: ProviderOperation, client: ProviderClient) async -> PickerScreen? {
        do throws(ProviderFailure) {
            switch operation {
            case let .list(services):
                guard !services.isEmpty else { return .empty }
                let items = try await client.list(services)
                return items.isEmpty ? .empty : .items(items)
            case let .credential(itemID, services):
                let credential = try await client.credential(itemID: itemID, services: services)
                guard !Task.isCancelled else { return nil }
                complete(with: credential)
                return nil
            }
        } catch {
            return PickerScreen(failure: error)
        }
    }

    private func complete(with credential: ProvidedCredential) {
        guard !isFinished else { return }
        isFinished = true
        extensionContext.completeRequest(
            withSelectedCredential: ASPasswordCredential(user: credential.username, password: credential.password),
            completionHandler: nil
        )
    }

    private func cancel(_ code: ASExtensionError.Code) {
        guard !isFinished else { return }
        isFinished = true
        activeTask?.cancel()
        extensionContext.cancelRequest(withError: ASExtensionError(code))
    }
}

private extension PickerScreen {
    init(failure: ProviderFailure) {
        switch failure {
        case .notRunning: self = .notRunning
        case .server(.locked): self = .locked
        case .server(.notFound): self = .failed(.notFound)
        case .server(.repromptRequired): self = .failed(.repromptRequired)
        case .timedOut: self = .failed(.timedOut)
        case .server(.invalidRequest), .server(.unavailable), .transport, .malformedResponse:
            self = .failed(.generic)
        }
    }
}
