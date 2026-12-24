import Foundation

public struct CommandError: LocalizedError, Equatable, Sendable {
    public var message: String
    public var errorDescription: String? { message }

    public init(message: String) { self.message = message }
}

/// Runs the installed hallpass. The app never runs it as root: the user does,
/// in Terminal.
public struct Command: Sendable {
    public static let installed = "/opt/hallpass/bin/hallpass"
    public var path: String

    public init(path: String = Command.installed) { self.path = path }

    public func config() async throws -> Config {
        let out: Data
        do {
            out = try await run(["config"])
        } catch let e as CommandError where e.message.contains("unknown command") {
            throw CommandError(message: "The installed hallpass is older than this app. Update it with make install.")
        }
        // Read the version first: another one may not decode.
        struct Version: Decodable { var version: Int }
        guard try JSONDecoder().decode(Version.self, from: out).version == Config.supported else {
            throw CommandError(message: "The installed hallpass and this app are different versions. Run make install to update both.")
        }
        return try JSONDecoder.hallpass.decode(Config.self, from: out)
    }

    public func status(check: Bool) async throws -> Status {
        try JSONDecoder.hallpass.decode(Status.self, from: await run(["status", "--json"] + (check ? ["--check"] : [])))
    }

    public func preview(_ plan: Data) async throws -> PlanPreview {
        try JSONDecoder.hallpass.decode(PlanPreview.self, from: await run(["apply", "--dry-run", "--json", "-"], input: plan))
    }

    /// The command the user confirms a plan with.
    public static func apply(planAt path: String) -> String {
        "/usr/bin/sudo \(installed) apply " + quote(path)
    }

    /// Quotes s for a shell.
    public static func quote(_ s: String) -> String {
        "'" + s.replacingOccurrences(of: "'", with: "'\\''") + "'"
    }

    /// Has Terminal type command. osascript takes it as an argument, so nothing
    /// in it can become part of the script.
    public static func typeInTerminal(_ command: String) async throws {
        let script = ["on run argv", "tell application \"Terminal\"", "activate", "do script (item 1 of argv)", "end tell", "end run"]
        _ = try await Command(path: "/usr/bin/osascript").run(script.flatMap { ["-e", $0] } + ["--", command])
    }

    func run(_ args: [String], input: Data = Data()) async throws -> Data {
        guard FileManager.default.isExecutableFile(atPath: path) else {
            throw CommandError(message: "There's no command at \(path).")
        }
        let path = path
        return try await withCheckedThrowingContinuation { done in
            DispatchQueue.global().async {
                done.resume(with: Result { try Self.wait(path, args, input) })
            }
        }
    }

    private static func wait(_ path: String, _ args: [String], _ input: Data) throws -> Data {
        let p = Process()
        p.executableURL = URL(fileURLWithPath: path)
        p.arguments = args
        // Otherwise a profile set for agents would pick what the app shows.
        p.environment = ProcessInfo.processInfo.environment.filter { !$0.key.hasPrefix("HALLPASS_") }
        // Files, since a full pipe that nothing reads would hang both sides.
        let dir = FileManager.default.temporaryDirectory.appendingPathComponent("hallpass-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
        defer { try? FileManager.default.removeItem(at: dir) }
        func file(_ name: String, _ data: Data = Data()) throws -> URL {
            let url = dir.appendingPathComponent(name)
            try data.write(to: url)
            return url
        }
        let out = try file("out"), err = try file("err")
        p.standardInput = try FileHandle(forReadingFrom: file("in", input))
        p.standardOutput = try FileHandle(forWritingTo: out)
        p.standardError = try FileHandle(forWritingTo: err)
        try p.run()
        // A broker that never answers would otherwise stop every later refresh.
        let limit = DispatchWorkItem { p.terminate() }
        DispatchQueue.global().asyncAfter(deadline: .now() + 60, execute: limit)
        p.waitUntilExit()
        limit.cancel()
        guard p.terminationStatus == 0 else {
            let said = String(decoding: try Data(contentsOf: err), as: UTF8.self)
            let line = said.split(separator: "\n").first.map(String.init) ?? "hallpass stopped with status \(p.terminationStatus)."
            throw CommandError(message: line.hasPrefix("hallpass: ") ? String(line.dropFirst(10)) : line)
        }
        return try Data(contentsOf: out)
    }
}
