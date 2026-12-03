import AppKit
import AuthenticationServices

private enum ProviderOperation {
    case list(services: [ServiceIdentifier])
    case credential(itemID: String, services: [ServiceIdentifier])
    case oneTimeCodeList(services: [ServiceIdentifier])
    case oneTimeCode(itemID: String, services: [ServiceIdentifier])
    case passkeyAssertion(PasskeyAssertionRequest)
    case passkeyRegistration(PasskeyRegistrationRequest)

    var pendingScreen: PickerScreen {
        switch self {
        case .list, .credential, .oneTimeCodeList, .oneTimeCode: .loading
        case .passkeyAssertion, .passkeyRegistration: .awaitingConfirmation
        }
    }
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

    @available(macOS 15.0, *)
    override func prepareOneTimeCodeCredentialList(for serviceIdentifiers: [ASCredentialServiceIdentifier]) {
        pickerView.setTitle(for: serviceIdentifiers.first, oneTimeCode: true)
        start(.oneTimeCodeList(services: ServiceIdentifier.requestable(serviceIdentifiers)), retryable: true)
    }

    override func prepareCredentialList(
        for serviceIdentifiers: [ASCredentialServiceIdentifier],
        requestParameters: ASPasskeyCredentialRequestParameters
    ) {
        pickerView.setPasskeyTitle(relyingParty: requestParameters.relyingPartyIdentifier, registering: false)
        start(.passkeyAssertion(PasskeyAssertionRequest(
            relyingPartyID: requestParameters.relyingPartyIdentifier,
            clientDataHash: requestParameters.clientDataHash,
            allowedCredentialIDs: requestParameters.allowedCredentials,
            userVerification: UserVerification(requestParameters.userVerificationPreference)
        )), retryable: true)
    }

    override func prepareInterface(forPasskeyRegistration registrationRequest: any ASCredentialRequest) {
        guard let request = registrationRequest as? ASPasskeyCredentialRequest,
              let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
            cancel(.failed)
            return
        }
        pickerView.setPasskeyTitle(relyingParty: identity.relyingPartyIdentifier, registering: true)
        start(.passkeyRegistration(PasskeyRegistrationRequest(
            relyingPartyID: identity.relyingPartyIdentifier,
            clientDataHash: request.clientDataHash,
            userName: identity.userName,
            userHandle: identity.userHandle,
            excludedCredentialIDs: Self.excludedCredentialIDs(of: request),
            algorithms: request.supportedAlgorithms.map(\.rawValue),
            userVerification: UserVerification(request.userVerificationPreference)
        )), retryable: true)
    }

    override func prepareInterfaceToProvideCredential(for credentialRequest: any ASCredentialRequest) {
        if let request = credentialRequest as? ASPasskeyCredentialRequest {
            guard let identity = request.credentialIdentity as? ASPasskeyCredentialIdentity else {
                cancel(.credentialIdentityNotFound)
                return
            }
            pickerView.setPasskeyTitle(relyingParty: identity.relyingPartyIdentifier, registering: false)
            start(.passkeyAssertion(PasskeyAssertionRequest(
                relyingPartyID: identity.relyingPartyIdentifier,
                clientDataHash: request.clientDataHash,
                allowedCredentialIDs: [identity.credentialID],
                userVerification: UserVerification(request.userVerificationPreference)
            )), retryable: true)
            return
        }
        pickerView.setTitle(for: nil)
        guard let operation = Self.credentialOperation(for: credentialRequest) else {
            pickerView.render(.failed(.notFound))
            return
        }
        start(operation, retryable: true)
    }

    override func provideCredentialWithoutUserInteraction(for credentialRequest: any ASCredentialRequest) {
        // Passkey approval and user verification happen in the BearWarden window.
        if credentialRequest is ASPasskeyCredentialRequest {
            cancel(.userInteractionRequired)
            return
        }
        guard let client, let operation = Self.credentialOperation(for: credentialRequest) else {
            cancel(.credentialIdentityNotFound)
            return
        }
        activeTask = Task { [weak self] in
            do throws(ProviderFailure) {
                switch operation {
                case let .credential(itemID, services):
                    let credential = try await client.credential(itemID: itemID, services: services)
                    self?.complete(with: credential)
                case let .oneTimeCode(itemID, services):
                    let code = try await client.oneTimeCode(itemID: itemID, services: services)
                    self?.complete(withOneTimeCode: code)
                default:
                    self?.cancel(.credentialIdentityNotFound)
                }
            } catch {
                switch error {
                case .server(.notFound):
                    self?.cancel(.credentialIdentityNotFound)
                case .server(.locked), .server(.repromptRequired), .notRunning, .timedOut, .transport:
                    self?.cancel(.userInteractionRequired)
                case .server(.cancelled):
                    self?.cancel(.userCanceled)
                case .server(.invalidRequest), .server(.unavailable), .server(.unsupported), .malformedResponse:
                    self?.cancel(.failed)
                }
            }
        }
    }

    /// A password or one-time code request for one identity the system already chose.
    private static func credentialOperation(for request: any ASCredentialRequest) -> ProviderOperation? {
        if let identity = request.credentialIdentity as? ASPasswordCredentialIdentity {
            guard let itemID = identity.recordIdentifier,
                  let service = ServiceIdentifier(identity.serviceIdentifier) else { return nil }
            return .credential(itemID: itemID, services: [service])
        }
        if #available(macOS 15.0, *), let identity = request.credentialIdentity as? ASOneTimeCodeCredentialIdentity {
            guard let itemID = identity.recordIdentifier,
                  let service = ServiceIdentifier(identity.serviceIdentifier) else { return nil }
            return .oneTimeCode(itemID: itemID, services: [service])
        }
        return nil
    }

    private static func excludedCredentialIDs(of request: ASPasskeyCredentialRequest) -> [Data] {
        guard #available(macOS 15.0, *) else { return [] }
        return request.excludedCredentials?.map(\.credentialID) ?? []
    }

    private func retry() {
        guard let retryOperation else { return }
        start(retryOperation, retryable: true)
    }

    private func choose(_ item: ListedItem) {
        switch retryOperation {
        case let .list(services):
            start(.credential(itemID: item.id, services: services), retryable: false)
        case let .oneTimeCodeList(services):
            start(.oneTimeCode(itemID: item.id, services: services), retryable: false)
        default:
            return
        }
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
        pickerView.render(operation.pendingScreen)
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
            case let .oneTimeCodeList(services):
                guard !services.isEmpty else { return .emptyOneTimeCodes }
                let items = try await client.oneTimeCodeList(services)
                return items.isEmpty ? .emptyOneTimeCodes : .items(items)
            case let .oneTimeCode(itemID, services):
                let code = try await client.oneTimeCode(itemID: itemID, services: services)
                guard !Task.isCancelled else { return nil }
                complete(withOneTimeCode: code)
                return nil
            case let .passkeyAssertion(request):
                let assertion = try await client.passkeyAssertion(request)
                guard !Task.isCancelled else { return nil }
                complete(request, with: assertion)
                return nil
            case let .passkeyRegistration(request):
                let registration = try await client.passkeyRegistration(request)
                guard !Task.isCancelled else { return nil }
                complete(request, with: registration)
                return nil
            }
        } catch .server(.cancelled) {
            if !Task.isCancelled { cancel(.userCanceled) }
            return nil
        } catch {
            return PickerScreen(failure: error, operation: operation)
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

    private func complete(withOneTimeCode code: String) {
        guard #available(macOS 15.0, *) else {
            cancel(.failed)
            return
        }
        guard !isFinished else { return }
        isFinished = true
        extensionContext.completeOneTimeCodeRequest(using: ASOneTimeCodeCredential(code: code), completionHandler: nil)
    }

    private func complete(_ request: PasskeyAssertionRequest, with assertion: PasskeyAssertion) {
        guard !isFinished else { return }
        isFinished = true
        extensionContext.completeAssertionRequest(
            using: ASPasskeyAssertionCredential(
                userHandle: assertion.userHandle,
                relyingParty: request.relyingPartyID,
                signature: assertion.signature,
                clientDataHash: request.clientDataHash,
                authenticatorData: assertion.authenticatorData,
                credentialID: assertion.credentialID
            ),
            completionHandler: nil
        )
    }

    private func complete(_ request: PasskeyRegistrationRequest, with registration: PasskeyRegistration) {
        guard !isFinished else { return }
        isFinished = true
        extensionContext.completeRegistrationRequest(
            using: ASPasskeyRegistrationCredential(
                relyingParty: request.relyingPartyID,
                clientDataHash: request.clientDataHash,
                credentialID: registration.credentialID,
                attestationObject: registration.attestationObject
            ),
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
    init(failure: ProviderFailure, operation: ProviderOperation) {
        switch (failure, operation) {
        case (.notRunning, _): self = .notRunning
        case (.server(.locked), _): self = .locked
        case (.server(.repromptRequired), _): self = .failed(.repromptRequired)
        case (.timedOut, _): self = .failed(.timedOut)
        case (.server(.unsupported), _): self = .failed(.passkeyUnsupported)
        case (.server(.notFound), .list), (.server(.notFound), .credential),
             (.server(.notFound), .oneTimeCodeList), (.server(.notFound), .oneTimeCode): self = .failed(.notFound)
        case (.server(.notFound), .passkeyAssertion): self = .failed(.passkeyNotFound)
        case (.server(.notFound), .passkeyRegistration): self = .failed(.passkeyLoginMissing)
        case (_, .list), (_, .credential): self = .failed(.generic)
        case (_, .oneTimeCodeList), (_, .oneTimeCode): self = .failed(.oneTimeCodeGeneric)
        case (_, .passkeyAssertion), (_, .passkeyRegistration): self = .failed(.passkeyGeneric)
        }
    }
}
