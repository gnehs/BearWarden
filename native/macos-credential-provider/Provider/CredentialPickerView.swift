import AppKit
import AuthenticationServices

enum PickerMessage: Equatable {
    case generic
    case timedOut
    case notFound
    case repromptRequired
    case openFailed
    case passkeyGeneric
    case passkeyNotFound
    case passkeyLoginMissing
    case passkeyUnsupported
    case oneTimeCodeGeneric

    var text: String {
        switch self {
        case .generic: NSLocalizedString("error.generic", comment: "")
        case .timedOut: NSLocalizedString("error.timedOut", comment: "")
        case .notFound: NSLocalizedString("error.notFound", comment: "")
        case .repromptRequired: NSLocalizedString("error.repromptRequired", comment: "")
        case .openFailed: NSLocalizedString("error.openFailed", comment: "")
        case .passkeyGeneric: NSLocalizedString("error.passkeyGeneric", comment: "")
        case .passkeyNotFound: NSLocalizedString("error.passkeyNotFound", comment: "")
        case .passkeyLoginMissing: NSLocalizedString("error.passkeyLoginMissing", comment: "")
        case .passkeyUnsupported: NSLocalizedString("error.passkeyUnsupported", comment: "")
        case .oneTimeCodeGeneric: NSLocalizedString("error.oneTimeCodeGeneric", comment: "")
        }
    }
}

enum PickerScreen: Equatable {
    case loading
    /// A passkey request is waiting for the user to approve it in the BearWarden window.
    case awaitingConfirmation
    case items([ListedItem])
    case locked
    case notRunning
    case empty
    case emptyOneTimeCodes
    case failed(PickerMessage)
}

@MainActor
final class CredentialPickerView: NSView, NSTableViewDataSource, NSTableViewDelegate {
    private enum PrimaryAction {
        case fill, retry, openBearWarden
    }

    var onCancel: () -> Void = {}
    var onRetry: () -> Void = {}
    var onOpenBearWarden: () -> Void = {}
    var onChoose: (ListedItem) -> Void = { _ in }

    private let titleLabel = NSTextField(labelWithString: "")
    private let tableView = NSTableView()
    private let scrollView = NSScrollView()
    private let spinner = NSProgressIndicator()
    private let messageLabel = NSTextField(wrappingLabelWithString: "")
    private let statusContainer = NSStackView()
    private let cancelButton = NSButton(title: NSLocalizedString("button.cancel", comment: ""), target: nil, action: nil)
    private let primaryButton = NSButton(title: "", target: nil, action: nil)
    private var items: [ListedItem] = []
    private var primaryAction: PrimaryAction?

    init() {
        super.init(frame: NSRect(x: 0, y: 0, width: 420, height: 340))
        build()
        setTitle(for: nil)
    }

    @available(*, unavailable)
    required init?(coder: NSCoder) { nil }

    func setTitle(for service: ASCredentialServiceIdentifier?, oneTimeCode: Bool = false) {
        guard let service else {
            titleLabel.stringValue = "BearWarden"
            return
        }
        let displayName = service.type == .URL
            ? URL(string: service.identifier)?.host() ?? service.identifier
            : service.identifier
        let format = oneTimeCode
            ? NSLocalizedString("title.chooseOneTimeCode", comment: "")
            : NSLocalizedString("title.chooseLogin", comment: "")
        titleLabel.stringValue = String(format: format, displayName)
    }

    func setPasskeyTitle(relyingParty: String, registering: Bool) {
        let format = registering
            ? NSLocalizedString("title.passkeyRegistration", comment: "")
            : NSLocalizedString("title.passkeyAssertion", comment: "")
        titleLabel.stringValue = String(format: format, relyingParty)
    }

    func render(_ screen: PickerScreen) {
        let showsList: Bool
        switch screen {
        case .loading:
            showsList = false
            showStatus(NSLocalizedString("status.loading", comment: ""), busy: true)
            setPrimary(nil)
        case .awaitingConfirmation:
            showsList = false
            showStatus(NSLocalizedString("status.awaitingConfirmation", comment: ""), busy: true)
            setPrimary(nil)
        case let .items(items):
            showsList = true
            self.items = items
            tableView.reloadData()
            tableView.selectRowIndexes(IndexSet(integer: 0), byExtendingSelection: false)
            setPrimary(.fill)
        case .locked:
            showsList = false
            showStatus(NSLocalizedString("status.locked", comment: ""), busy: false)
            setPrimary(.retry)
        case .notRunning:
            showsList = false
            showStatus(NSLocalizedString("status.notRunning", comment: ""), busy: false)
            setPrimary(.openBearWarden)
        case .empty:
            showsList = false
            showStatus(NSLocalizedString("status.empty", comment: ""), busy: false)
            setPrimary(nil)
        case .emptyOneTimeCodes:
            showsList = false
            showStatus(NSLocalizedString("status.emptyOneTimeCodes", comment: ""), busy: false)
            setPrimary(nil)
        case let .failed(message):
            showsList = false
            showStatus(message.text, busy: false)
            setPrimary(.retry)
        }
        scrollView.isHidden = !showsList
        statusContainer.isHidden = showsList
        window?.makeFirstResponder(showsList ? tableView : primaryButton.isHidden ? cancelButton : primaryButton)
    }

    private func build() {
        titleLabel.font = .boldSystemFont(ofSize: NSFont.systemFontSize + 1)
        titleLabel.lineBreakMode = .byTruncatingMiddle

        let column = NSTableColumn(identifier: NSUserInterfaceItemIdentifier("item"))
        tableView.addTableColumn(column)
        tableView.headerView = nil
        tableView.rowHeight = 40
        tableView.style = .inset
        tableView.allowsEmptySelection = false
        tableView.dataSource = self
        tableView.delegate = self
        tableView.target = self
        tableView.doubleAction = #selector(chooseSelectedItem)
        tableView.setAccessibilityLabel(NSLocalizedString("list.accessibilityLabel", comment: ""))
        scrollView.documentView = tableView
        scrollView.hasVerticalScroller = true
        scrollView.borderType = .noBorder
        scrollView.setContentHuggingPriority(.defaultLow, for: .vertical)

        spinner.style = .spinning
        spinner.controlSize = .small
        messageLabel.alignment = .center
        messageLabel.textColor = .secondaryLabelColor
        let statusStack = NSStackView(views: [spinner, messageLabel])
        statusStack.orientation = .vertical
        statusStack.alignment = .centerX
        statusStack.spacing = 10
        statusContainer.addArrangedSubview(statusStack)
        statusContainer.orientation = .vertical
        statusContainer.alignment = .centerX
        statusContainer.distribution = .gravityAreas
        statusContainer.setContentHuggingPriority(.defaultLow, for: .vertical)

        cancelButton.target = self
        cancelButton.action = #selector(cancel)
        cancelButton.keyEquivalent = "\u{1b}"
        primaryButton.target = self
        primaryButton.action = #selector(performPrimaryAction)
        primaryButton.keyEquivalent = "\r"
        let spacer = NSView()
        spacer.setContentHuggingPriority(.init(1), for: .horizontal)
        let buttonRow = NSStackView(views: [spacer, cancelButton, primaryButton])
        buttonRow.orientation = .horizontal

        let rootStack = NSStackView(views: [titleLabel, scrollView, statusContainer, buttonRow])
        rootStack.orientation = .vertical
        rootStack.alignment = .leading
        rootStack.spacing = 12
        rootStack.edgeInsets = NSEdgeInsets(top: 20, left: 20, bottom: 20, right: 20)
        rootStack.translatesAutoresizingMaskIntoConstraints = false
        addSubview(rootStack)
        NSLayoutConstraint.activate([
            rootStack.leadingAnchor.constraint(equalTo: leadingAnchor),
            rootStack.trailingAnchor.constraint(equalTo: trailingAnchor),
            rootStack.topAnchor.constraint(equalTo: topAnchor),
            rootStack.bottomAnchor.constraint(equalTo: bottomAnchor),
            titleLabel.widthAnchor.constraint(equalTo: rootStack.widthAnchor, constant: -40),
            scrollView.widthAnchor.constraint(equalTo: titleLabel.widthAnchor),
            scrollView.heightAnchor.constraint(greaterThanOrEqualToConstant: 200),
            statusContainer.widthAnchor.constraint(equalTo: titleLabel.widthAnchor),
            statusContainer.heightAnchor.constraint(greaterThanOrEqualToConstant: 200),
            messageLabel.widthAnchor.constraint(lessThanOrEqualTo: statusContainer.widthAnchor),
            buttonRow.widthAnchor.constraint(equalTo: titleLabel.widthAnchor),
        ])
        scrollView.isHidden = true
    }

    private func showStatus(_ message: String, busy: Bool) {
        messageLabel.stringValue = message
        spinner.isHidden = !busy
        if busy { spinner.startAnimation(nil) } else { spinner.stopAnimation(nil) }
    }

    private func setPrimary(_ action: PrimaryAction?) {
        primaryAction = action
        primaryButton.isHidden = action == nil
        primaryButton.title = switch action {
        case .fill: NSLocalizedString("button.fill", comment: "")
        case .retry: NSLocalizedString("button.retry", comment: "")
        case .openBearWarden: NSLocalizedString("button.openBearWarden", comment: "")
        case nil: ""
        }
    }

    @objc private func cancel() {
        onCancel()
    }

    @objc private func performPrimaryAction() {
        switch primaryAction {
        case .fill: chooseSelectedItem()
        case .retry: onRetry()
        case .openBearWarden: onOpenBearWarden()
        case nil: break
        }
    }

    @objc private func chooseSelectedItem() {
        let row = tableView.selectedRow
        guard items.indices.contains(row) else { return }
        onChoose(items[row])
    }

    func numberOfRows(in tableView: NSTableView) -> Int {
        items.count
    }

    func tableView(_ tableView: NSTableView, viewFor tableColumn: NSTableColumn?, row: Int) -> NSView? {
        let item = items[row]
        let name = NSTextField(labelWithString: item.name)
        name.lineBreakMode = .byTruncatingTail
        let username = NSTextField(labelWithString: item.username)
        username.font = .systemFont(ofSize: NSFont.smallSystemFontSize)
        username.textColor = .secondaryLabelColor
        username.lineBreakMode = .byTruncatingTail
        let stack = NSStackView(views: [name, username])
        stack.orientation = .vertical
        stack.alignment = .leading
        stack.spacing = 1
        stack.setAccessibilityElement(true)
        stack.setAccessibilityRole(.cell)
        stack.setAccessibilityLabel(item.username.isEmpty ? item.name : "\(item.name), \(item.username)")
        return stack
    }
}
