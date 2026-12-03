import AuthenticationServices
import Foundation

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

enum ProviderRequest: Encodable, Sendable {
    case list(services: [ServiceIdentifier])
    case credential(itemID: String, services: [ServiceIdentifier])

    private enum CodingKeys: String, CodingKey {
        case v, op, services, itemId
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

enum ProviderErrorCode: String, Decodable, Sendable {
    case locked
    case notFound = "not-found"
    case repromptRequired = "reprompt-required"
    case invalidRequest = "invalid-request"
    case unavailable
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
    static let timeoutSeconds = 30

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

    private func send<Payload: Decodable & Sendable>(
        _ request: ProviderRequest,
        expecting _: Payload.Type
    ) async throws(ProviderFailure) -> Payload {
        guard let body = try? JSONEncoder().encode(request), body.count <= Self.maximumRequestBytes else {
            throw .transport
        }
        let path = socketPath
        let outcome: Result<Payload, ProviderFailure> = await withCheckedContinuation { continuation in
            // Socket I/O blocks for up to the timeout, so keep it off the cooperative pool.
            DispatchQueue.global(qos: .userInitiated).async {
                let result = Result { () throws(ProviderFailure) -> Data in
                    try FramedSocket.exchange(path: path, request: body)
                }.flatMap { data -> Result<Payload, ProviderFailure> in
                    guard let envelope = try? JSONDecoder().decode(ResponseEnvelope<Payload>.self, from: data) else {
                        return .failure(.malformedResponse)
                    }
                    return envelope.result
                }
                continuation.resume(returning: result)
            }
        }
        return try outcome.get()
    }
}

private enum FramedSocket {
    static func exchange(path: String, request: Data) throws(ProviderFailure) -> Data {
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
        defer { close(descriptor) }

        var enabled: Int32 = 1
        setsockopt(descriptor, SOL_SOCKET, SO_NOSIGPIPE, &enabled, socklen_t(MemoryLayout<Int32>.size))
        var timeout = timeval(tv_sec: ProviderClient.timeoutSeconds, tv_usec: 0)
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
