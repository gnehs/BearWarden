import AuthenticationServices
import Foundation
import os

struct ServiceIdentifier: Codable, Equatable, Sendable {
    enum Kind: String, Codable, Sendable {
        case domain
        case url
    }

    static let maximumIdentifierLength = 2048
    static let maximumPerRequest = 8

    let type: Kind
    let identifier: String

    init?(_ service: ASCredentialServiceIdentifier) {
        guard !service.identifier.isEmpty,
              service.identifier.count <= Self.maximumIdentifierLength else { return nil }
        switch service.type {
        case .domain: type = .domain
        case .URL: type = .url
        default: return nil
        }
        identifier = service.identifier
    }

    static func requestable(_ services: [ASCredentialServiceIdentifier]) -> [ServiceIdentifier] {
        Array(services.compactMap(ServiceIdentifier.init).prefix(maximumPerRequest))
    }
}

extension Data {
    init?(base64URLEncoded string: String) {
        guard string.utf8.allSatisfy({ byte in
            switch byte {
            case UInt8(ascii: "A")...UInt8(ascii: "Z"), UInt8(ascii: "a")...UInt8(ascii: "z"),
                 UInt8(ascii: "0")...UInt8(ascii: "9"), UInt8(ascii: "-"), UInt8(ascii: "_"):
                true
            default:
                false
            }
        }), string.utf8.count % 4 != 1 else { return nil }
        var base64 = string.replacingOccurrences(of: "-", with: "+").replacingOccurrences(of: "_", with: "/")
        base64 += String(repeating: "=", count: (4 - base64.utf8.count % 4) % 4)
        guard let data = Data(base64Encoded: base64), data.base64URLEncodedString() == string else { return nil }
        self = data
    }

    func base64URLEncodedString() -> String {
        base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }
}

enum UserVerification: String, Encodable, Sendable {
    case required
    case preferred
    case discouraged

    init(_ preference: ASAuthorizationPublicKeyCredentialUserVerificationPreference) {
        switch preference {
        case .required: self = .required
        case .discouraged: self = .discouraged
        default: self = .preferred
        }
    }
}

struct PasskeyAssertionRequest: Sendable {
    let relyingPartyID: String
    let clientDataHash: Data
    /// Empty for a discoverable sign-in.
    let allowedCredentialIDs: [Data]
    let userVerification: UserVerification
}

struct PasskeyRegistrationRequest: Sendable {
    let relyingPartyID: String
    let clientDataHash: Data
    let userName: String
    let userHandle: Data
    let excludedCredentialIDs: [Data]
    /// COSE algorithm identifiers in the relying party's order of preference.
    let algorithms: [Int]
    let userVerification: UserVerification
}

enum ProviderRequest: Encodable, Sendable {
    case list(services: [ServiceIdentifier])
    case credential(itemID: String, services: [ServiceIdentifier])
    case oneTimeCodeList(services: [ServiceIdentifier])
    case oneTimeCode(itemID: String, services: [ServiceIdentifier])
    case passkeyGet(PasskeyAssertionRequest)
    case passkeyCreate(PasskeyRegistrationRequest)

    /// Passkey requests wait for the user to approve and verify in BearWarden.
    var timeoutSeconds: Int {
        switch self {
        case .list, .credential, .oneTimeCodeList, .oneTimeCode: 30
        case .passkeyGet, .passkeyCreate: 180
        }
    }

    private enum CodingKeys: String, CodingKey {
        case v, op, services, itemId, rpId, clientDataHash, allowCredentialIds, userVerification
        case userName, userHandle, excludeCredentialIds, algorithms
    }

    func encode(to encoder: any Encoder) throws {
        var container = encoder.container(keyedBy: CodingKeys.self)
        try container.encode(1, forKey: .v)
        switch self {
        case let .list(services):
            try container.encode("list", forKey: .op)
            try container.encode(services, forKey: .services)
        case let .credential(itemID, services):
            try container.encode("credential", forKey: .op)
            try container.encode(itemID, forKey: .itemId)
            try container.encode(services, forKey: .services)
        case let .oneTimeCodeList(services):
            try container.encode("one-time-code-list", forKey: .op)
            try container.encode(services, forKey: .services)
        case let .oneTimeCode(itemID, services):
            try container.encode("one-time-code", forKey: .op)
            try container.encode(itemID, forKey: .itemId)
            try container.encode(services, forKey: .services)
        case let .passkeyGet(request):
            try container.encode("passkey-get", forKey: .op)
            try container.encode(request.relyingPartyID, forKey: .rpId)
            try container.encode(request.clientDataHash.base64URLEncodedString(), forKey: .clientDataHash)
            try container.encode(request.allowedCredentialIDs.map { $0.base64URLEncodedString() }, forKey: .allowCredentialIds)
            try container.encode(request.userVerification, forKey: .userVerification)
        case let .passkeyCreate(request):
            try container.encode("passkey-create", forKey: .op)
            try container.encode(request.relyingPartyID, forKey: .rpId)
            try container.encode(request.clientDataHash.base64URLEncodedString(), forKey: .clientDataHash)
            try container.encode(request.userName, forKey: .userName)
            try container.encode(request.userHandle.base64URLEncodedString(), forKey: .userHandle)
            try container.encode(request.excludedCredentialIDs.map { $0.base64URLEncodedString() }, forKey: .excludeCredentialIds)
            try container.encode(request.algorithms, forKey: .algorithms)
            try container.encode(request.userVerification, forKey: .userVerification)
        }
    }
}

struct ListedItem: Decodable, Equatable, Sendable {
    let id: String
    let name: String
    let username: String
    let reprompt: Bool
}

struct ProvidedCredential: Decodable, Sendable {
    let username: String
    let password: String
}

private extension KeyedDecodingContainer {
    func decodeBase64URL(forKey key: Key, allowEmpty: Bool = false) throws -> Data {
        guard let data = Data(base64URLEncoded: try decode(String.self, forKey: key)), allowEmpty || !data.isEmpty else {
            throw DecodingError.dataCorruptedError(forKey: key, in: self, debugDescription: "Invalid base64url")
        }
        return data
    }
}

struct PasskeyAssertion: Decodable, Sendable {
    let credentialID: Data
    let userHandle: Data
    let authenticatorData: Data
    let signature: Data

    private enum CodingKeys: String, CodingKey {
        case credentialId, userHandle, authenticatorData, signature
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        credentialID = try container.decodeBase64URL(forKey: .credentialId)
        // A non-discoverable credential may have no stored user handle; main sends it as "".
        userHandle = try container.decodeBase64URL(forKey: .userHandle, allowEmpty: true)
        authenticatorData = try container.decodeBase64URL(forKey: .authenticatorData)
        signature = try container.decodeBase64URL(forKey: .signature)
    }
}

struct PasskeyRegistration: Decodable, Sendable {
    let credentialID: Data
    let attestationObject: Data

    private enum CodingKeys: String, CodingKey {
        case credentialId, attestationObject
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        credentialID = try container.decodeBase64URL(forKey: .credentialId)
        attestationObject = try container.decodeBase64URL(forKey: .attestationObject)
    }
}

enum ProviderErrorCode: String, Decodable, Sendable {
    case locked
    case notFound = "not-found"
    case repromptRequired = "reprompt-required"
    case invalidRequest = "invalid-request"
    case unavailable
    /// The user declined in BearWarden, or user verification failed.
    case cancelled
    case unsupported
}

enum ProviderFailure: Error, Equatable {
    /// No socket, or nothing listening on it: BearWarden is not running.
    case notRunning
    case timedOut
    case transport
    case malformedResponse
    case server(ProviderErrorCode)
}

struct ListPayload: Decodable, Sendable {
    let items: [ListedItem]
}

struct CredentialPayload: Decodable, Sendable {
    let credential: ProvidedCredential
}

struct OneTimeCodePayload: Decodable, Sendable {
    struct Code: Decodable, Sendable {
        let code: String
    }

    let oneTimeCode: Code
}

struct PasskeyAssertionPayload: Decodable, Sendable {
    let passkeyAssertion: PasskeyAssertion
}

struct PasskeyRegistrationPayload: Decodable, Sendable {
    let passkeyRegistration: PasskeyRegistration
}

/// `{ "v": 1, "ok": true, ...Payload }` or `{ "v": 1, "ok": false, "error": code }`.
private struct ResponseEnvelope<Payload: Decodable>: Decodable {
    let result: Result<Payload, ProviderFailure>

    private enum CodingKeys: String, CodingKey {
        case v, ok, error
    }

    init(from decoder: any Decoder) throws {
        let container = try decoder.container(keyedBy: CodingKeys.self)
        guard try container.decode(Int.self, forKey: .v) == 1 else { throw ProviderFailure.malformedResponse }
        if try container.decode(Bool.self, forKey: .ok) {
            result = .success(try Payload(from: decoder))
        } else {
            result = .failure(.server(try container.decode(ProviderErrorCode.self, forKey: .error)))
        }
    }
}

struct ProviderClient: Sendable {
    static let appGroupIdentifier = "B9L8C6DP9L.net.gnehs.bearwarden"
    static let socketName = "cp.sock"
    static let maximumRequestBytes = 16 * 1024
    static let maximumResponseBytes = 256 * 1024

    let socketPath: String

    init?() {
        guard let container = FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: Self.appGroupIdentifier
        ) else { return nil }
        socketPath = container.appendingPathComponent(Self.socketName).path
    }

    func list(_ services: [ServiceIdentifier]) async throws(ProviderFailure) -> [ListedItem] {
        try await send(.list(services: services), expecting: ListPayload.self).items
    }

    func credential(itemID: String, services: [ServiceIdentifier]) async throws(ProviderFailure) -> ProvidedCredential {
        try await send(.credential(itemID: itemID, services: services), expecting: CredentialPayload.self).credential
    }

    func oneTimeCodeList(_ services: [ServiceIdentifier]) async throws(ProviderFailure) -> [ListedItem] {
        try await send(.oneTimeCodeList(services: services), expecting: ListPayload.self).items
    }

    func oneTimeCode(itemID: String, services: [ServiceIdentifier]) async throws(ProviderFailure) -> String {
        try await send(.oneTimeCode(itemID: itemID, services: services), expecting: OneTimeCodePayload.self).oneTimeCode.code
    }

    func passkeyAssertion(_ request: PasskeyAssertionRequest) async throws(ProviderFailure) -> PasskeyAssertion {
        try await send(.passkeyGet(request), expecting: PasskeyAssertionPayload.self).passkeyAssertion
    }

    func passkeyRegistration(_ request: PasskeyRegistrationRequest) async throws(ProviderFailure) -> PasskeyRegistration {
        try await send(.passkeyCreate(request), expecting: PasskeyRegistrationPayload.self).passkeyRegistration
    }

    private func send<Payload: Decodable & Sendable>(
        _ request: ProviderRequest,
        expecting _: Payload.Type
    ) async throws(ProviderFailure) -> Payload {
        guard let body = try? JSONEncoder().encode(request), body.count <= Self.maximumRequestBytes else {
            throw .transport
        }
        let path = socketPath
        let timeoutSeconds = request.timeoutSeconds
        let connection = SocketConnection()
        let outcome: Result<Payload, ProviderFailure> = await withTaskCancellationHandler {
            await withCheckedContinuation { continuation in
                // Socket I/O blocks for up to the timeout, so keep it off the cooperative pool.
                DispatchQueue.global(qos: .userInitiated).async {
                    let result = Result { () throws(ProviderFailure) -> Data in
                        try FramedSocket.exchange(
                            path: path,
                            request: body,
                            timeoutSeconds: timeoutSeconds,
                            connection: connection
                        )
                    }.flatMap { data -> Result<Payload, ProviderFailure> in
                        guard let envelope = try? JSONDecoder().decode(ResponseEnvelope<Payload>.self, from: data) else {
                            return .failure(.malformedResponse)
                        }
                        return envelope.result
                    }
                    continuation.resume(returning: result)
                }
            }
        } onCancel: {
            // Closing the connection before a response tells BearWarden to abort the ceremony.
            connection.cancel()
        }
        return try outcome.get()
    }
}

/// Lets a cancelled task shut down the socket that a blocking read is waiting on.
private final class SocketConnection: Sendable {
    private struct State {
        var descriptor: Int32?
        var isCancelled = false
    }

    private let state = OSAllocatedUnfairLock(initialState: State())

    /// Returns false when the request was cancelled before the socket opened.
    func attach(_ descriptor: Int32) -> Bool {
        state.withLock { state in
            guard !state.isCancelled else { return false }
            state.descriptor = descriptor
            return true
        }
    }

    /// Must run before the descriptor is closed, so `cancel` never touches a reused descriptor.
    func detach() {
        state.withLock { $0.descriptor = nil }
    }

    func cancel() {
        state.withLock { state in
            state.isCancelled = true
            if let descriptor = state.descriptor { shutdown(descriptor, SHUT_RDWR) }
        }
    }
}

private enum FramedSocket {
    static func exchange(
        path: String,
        request: Data,
        timeoutSeconds: Int,
        connection: SocketConnection
    ) throws(ProviderFailure) -> Data {
        var address = sockaddr_un()
        address.sun_family = sa_family_t(AF_UNIX)
        let pathBytes = Array(path.utf8)
        let capacity = MemoryLayout.size(ofValue: address.sun_path)
        guard pathBytes.count < capacity else { throw .transport }
        withUnsafeMutableBytes(of: &address.sun_path) { buffer in
            buffer.copyBytes(from: pathBytes)
        }
        address.sun_len = UInt8(MemoryLayout<sockaddr_un>.size)

        let descriptor = socket(AF_UNIX, SOCK_STREAM, 0)
        guard descriptor >= 0 else { throw .transport }
        defer {
            connection.detach()
            close(descriptor)
        }
        guard connection.attach(descriptor) else { throw .transport }

        var enabled: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: timeoutSeconds, tv_usec: 0)
        setsockopt(descriptor, SOL_SOCKET, SO_RCVTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))
        setsockopt(descriptor, SOL_SOCKET, SO_SNDTIMEO, &timeout, socklen_t(MemoryLayout<timeval>.size))

        let connected = withUnsafePointer(to: &address) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
                connect(descriptor, $0, socklen_t(MemoryLayout<sockaddr_un>.size))
            }
        }
        if connected != 0 {
            throw errno == ENOENT || errno == ECONNREFUSED ? .notRunning : .transport
        }

        try writeAll(descriptor, withUnsafeBytes(of: UInt32(request.count).bigEndian) { Data($0) } + request)

        let header = try readExactly(descriptor, count: 4)
        let responseLength = header.reduce(0) { ($0 << 8) | Int($1) }
        guard responseLength > 0, responseLength <= ProviderClient.maximumResponseBytes else {
            throw .malformedResponse
        }
        return try readExactly(descriptor, count: responseLength)
    }

    private static func writeAll(_ descriptor: Int32, _ data: Data) throws(ProviderFailure) {
        var offset = 0
        while offset < data.count {
            let written = data.withUnsafeBytes { buffer in
                write(descriptor, buffer.baseAddress! + offset, data.count - offset)
            }
            if written > 0 {
                offset += written
            } else if written < 0, errno == EINTR {
                continue
            } else {
                throw failure(forErrno: errno)
            }
        }
    }

    private static func readExactly(_ descriptor: Int32, count: Int) throws(ProviderFailure) -> Data {
        var data = Data(count: count)
        var offset = 0
        while offset < count {
            let received = data.withUnsafeMutableBytes { buffer in
                read(descriptor, buffer.baseAddress! + offset, count - offset)
            }
            if received > 0 {
                offset += received
            } else if received == 0 {
                throw .malformedResponse
            } else if errno == EINTR {
                continue
            } else {
                throw failure(forErrno: errno)
            }
        }
        return data
    }

    private static func failure(forErrno code: Int32) -> ProviderFailure {
        code == EAGAIN || code == EWOULDBLOCK ? .timedOut : .transport
    }
}
