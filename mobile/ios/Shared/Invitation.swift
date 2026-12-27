import Foundation

enum Failure: Error { case refused }

struct IceServer: Codable {
    let urls: [String]
    let username: String?
    let credential: String?

    enum CodingKeys: CodingKey { case urls, username, credential }
    init(from decoder: Decoder) throws {
        let values = try decoder.container(keyedBy: CodingKeys.self)
        if let url = try? values.decode(String.self, forKey: .urls) { urls = [url] }
        else { urls = try values.decode([String].self, forKey: .urls) }
        username = try values.decodeIfPresent(String.self, forKey: .username)
        credential = try values.decodeIfPresent(String.self, forKey: .credential)
    }
}

struct Invitation: Codable {
    let session: String
    let token: String
    let technician: String
    let organization: String
    let ice_servers: [IceServer]
}

enum Server {
    static let host = Bundle.main.object(forInfoDictionaryKey: "FlywatHost") as! String
    static let app = Bundle.main.object(forInfoDictionaryKey: "FlywatBundle") as! String
    static let client: URLSession = {
        let config = URLSessionConfiguration.ephemeral
        config.httpCookieStorage = nil
        config.urlCache = nil
        config.urlCredentialStorage = nil
        config.timeoutIntervalForRequest = 15
        return URLSession(configuration: config, delegate: RefuseRedirects(), delegateQueue: nil)
    }()

    private final class RefuseRedirects: NSObject, URLSessionTaskDelegate {
        func urlSession(_ session: URLSession, task: URLSessionTask, willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest, completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(nil)
        }
    }

    static func redeem(invite: String?, code: String) async throws -> Invitation {
        let fields: [String: String]
        #if FLYWAT_CODE_ONLY
        guard invite == nil, let digits = Policy.code(code) else { throw Failure.refused }
        fields = ["code": digits]
        #else
        if let invite { fields = ["invite": invite] }
        else if let digits = Policy.code(code) { fields = ["code": digits] }
        else { throw Failure.refused }
        #endif
        var request = URLRequest(url: URL(string: "https://\(host)/api/support/mobile/redeem")!)
        request.httpMethod = "POST"
        request.setValue("application/json", forHTTPHeaderField: "Content-Type")
        request.httpBody = try JSONSerialization.data(withJSONObject: fields)
        let (data, response) = try await client.data(for: request)
        guard let http = response as? HTTPURLResponse, http.statusCode == 200,
              data.count <= 65536 else { throw Failure.refused }
        return try JSONDecoder().decode(Invitation.self, from: data)
    }

    static func socket(_ invitation: Invitation) -> URLSessionWebSocketTask {
        var request = URLRequest(url: URL(string: "wss://\(host)/api/support/mobile/ws")!)
        request.setValue("Bearer " + invitation.token, forHTTPHeaderField: "Authorization")
        let task = client.webSocketTask(with: request)
        task.maximumMessageSize = 65536
        task.resume()
        return task
    }
    static func decline(_ invitation: Invitation) {
        let task = socket(invitation)
        task.send(.string(#"{"type":"decline"}"#)) { _ in
            task.cancel(with: .normalClosure, reason: nil)
        }
    }
}
