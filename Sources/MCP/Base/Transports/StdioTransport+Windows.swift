import Logging

import struct Foundation.Data
import Synchronization

#if canImport(WinSDK)
    import WinSDK
    import ucrt

    #if canImport(System)
        import System
    #else
        @preconcurrency import SystemPackage
    #endif

    /// An implementation of the MCP stdio transport protocol for Windows.
    ///
    /// This transport implements the [stdio transport](https://modelcontextprotocol.io/specification/2025-11-25/basic/transports#stdio)
    /// specification from the Model Context Protocol, with the same API as on the other
    /// platforms.
    ///
    /// The stdio handles a client passes to a server are pipes opened for synchronous I/O:
    /// Windows can't wait until such a pipe is readable or writable, and an overlapped
    /// read or write needs a handle opened for it. So the transport reads and writes on
    /// two threads of its own with blocking `ReadFile` and `WriteFile` calls, which never
    /// hold a Swift concurrency thread. ``disconnect()`` ends a call that is waiting with
    /// `CancelSynchronousIo`. A file or a device such as `NUL` is read and written the
    /// same way.
    ///
    /// A received message longer than `maximumMessageLength` (16 MiB by default) ends
    /// the receive stream with `internalError`. The end of the input finishes the receive
    /// stream normally; a read that fails finishes it with ``MCPError/transportError(_:)``.
    /// A send to a pipe whose reader has closed throws ``MCPError/transportError(_:)``.
    public actor StdioTransport: Transport {
        let maximumMessageLength: Int
        private let input: FileDescriptor
        private let output: FileDescriptor
        /// Logger instance for transport-related events
        public nonisolated let logger: Logger

        private var isConnected = false
        /// Whether ``disconnect()`` ran: the transport cannot connect again.
        private var isClosed = false
        private var reader: IOThread?
        private var writer: IOThread?
        /// Set by ``disconnect()`` before it cancels the threads' I/O, so a read or write
        /// that the cancellation ended, or that hasn't started yet, stops.
        private let closing = Closing()
        /// The sends in progress, including those waiting for their turn.
        private(set) var activeSends = 0
        private var sendsDrained: CheckedContinuation<Void, Never>?
        /// Whether a send holds the output. The others wait in `sendWaiters`, oldest first.
        private var isSending = false
        private var sendWaiters: [(id: UInt64, continuation: CheckedContinuation<Void, Swift.Error>)] = []
        private var nextSendWaiterID: UInt64 = 0
        private let messageStream: AsyncThrowingStream<Data, Swift.Error>
        private let messageContinuation: AsyncThrowingStream<Data, Swift.Error>.Continuation

        static let maxMessageLength = ServerSentEventParser.maxLineLength

        static let messageTooLong = "Message longer than 16 MiB"

        static func messageTooLong(limit: Int) -> String {
            limit == maxMessageLength ? messageTooLong : "Message longer than \(limit) bytes"
        }

        /// Creates a new stdio transport with the specified file descriptors.
        ///
        /// - Parameters:
        ///   - input: File descriptor for reading (defaults to standard input).
        ///   - output: File descriptor for writing (defaults to standard output).
        ///   - maximumMessageLength: The most bytes a received message may hold; a longer one
        ///     ends the receive stream with `internalError`. Defaults to 16 MiB. Pass `Int.max`
        ///     for no limit. Must be positive.
        ///   - logger: Optional logger instance for transport events.
        public init(
            input: FileDescriptor = FileDescriptor.standardInput,
            output: FileDescriptor = FileDescriptor.standardOutput,
            maximumMessageLength: Int = 16 << 20,
            logger: Logger? = nil
        ) {
            precondition(maximumMessageLength > 0, "maximumMessageLength must be positive")
            self.maximumMessageLength = maximumMessageLength
            self.input = input
            self.output = output
            self.logger =
                logger
                ?? Logger(
                    label: "mcp.transport.stdio",
                    factory: { _ in SwiftLogNoOpLogHandler() })

            var continuation: AsyncThrowingStream<Data, Swift.Error>.Continuation!
            self.messageStream = AsyncThrowingStream { continuation = $0 }
            self.messageContinuation = continuation
        }

        /// Establishes connection with the transport and starts reading.
        ///
        /// - Throws: ``MCPError/transportError(_:)`` when a descriptor is not open or a
        ///   thread cannot be started, ``MCPError/alreadyConnected`` when the transport is
        ///   already connected, and ``MCPError/connectionClosed`` after ``disconnect()``.
        public func connect() async throws {
            guard !isConnected else {
                throw MCPError.alreadyConnected
            }
            guard !isClosed else {
                throw MCPError.connectionClosed
            }

            let inputHandle = try Self.handle(of: input)
            // Fails now rather than at the first send when the output isn't open.
            _ = try Self.handle(of: output)
            let reader = try IOThread()
            let writer: IOThread
            do {
                writer = try IOThread()
            } catch {
                reader.stop()
                throw error
            }
            self.reader = reader
            self.writer = writer
            isConnected = true
            logger.debug("Transport connected successfully")

            reader.submit { [closing, logger, maximumMessageLength, messageContinuation] in
                Self.readLoop(
                    from: inputHandle, closing: closing, logger: logger,
                    maximumMessageLength: maximumMessageLength, continuation: messageContinuation)
            }
        }

        /// The Win32 handle behind `descriptor`.
        private static func handle(of descriptor: FileDescriptor) throws -> Win32Handle {
            let raw = _get_osfhandle(descriptor.rawValue)
            guard raw != -1, raw != -2, let handle = HANDLE(bitPattern: raw) else {
                throw MCPError.transportError(Errno.badFileDescriptor)
            }
            return Win32Handle(value: handle)
        }

        /// Reads `handle` until its end, an error or ``disconnect()``, and yields each
        /// newline-delimited message. Runs on the reader thread.
        private static func readLoop(
            from handle: Win32Handle,
            closing: Closing,
            logger: Logger,
            maximumMessageLength: Int,
            continuation: AsyncThrowingStream<Data, Swift.Error>.Continuation
        ) {
            let bufferSize = 65536
            var buffer = [UInt8](repeating: 0, count: bufferSize)
            var pendingData = Data()
            var searched = 0
            var failure: MCPError?

            while !closing.isSet {
                var bytesRead: DWORD = 0
                let succeeded = buffer.withUnsafeMutableBytes { pointer in
                    ReadFile(handle.value, pointer.baseAddress, DWORD(bufferSize), &bytesRead, nil)
                }
                if !succeeded {
                    let error = GetLastError()
                    if closing.isSet {
                        break
                    }
                    // The writer closed its end of the pipe: the end of the input.
                    if error == DWORD(ERROR_BROKEN_PIPE) || error == DWORD(ERROR_HANDLE_EOF) {
                        logger.notice("EOF received")
                        break
                    }
                    logger.error("Read error occurred", metadata: ["error": "\(error)"])
                    failure = .transportError(Win32Error(code: error))
                    break
                }
                if bytesRead == 0 {
                    // A file at its end.
                    logger.notice("EOF received")
                    break
                }

                pendingData.append(contentsOf: buffer[..<Int(bytesRead)])

                var tooLong = false
                while true {
                    let unsearched = pendingData[(pendingData.startIndex + searched)...]
                    guard let newlineIndex = unsearched.firstIndex(of: UInt8(ascii: "\n")) else {
                        searched = pendingData.count
                        break
                    }
                    let messageLength = newlineIndex - pendingData.startIndex
                    guard messageLength <= maximumMessageLength else {
                        tooLong = true
                        break
                    }
                    let message = Data(pendingData[..<newlineIndex])
                    pendingData = pendingData[(newlineIndex + 1)...]
                    searched = 0
                    if !message.isEmpty {
                        logger.trace("Message received", metadata: ["size": "\(message.count)"])
                        continuation.yield(message)
                    }
                }
                if tooLong || pendingData.count > maximumMessageLength {
                    logger.error(
                        "Received a message longer than the limit",
                        metadata: ["limit": "\(maximumMessageLength)"])
                    failure = .internalError(Self.messageTooLong(limit: maximumMessageLength))
                    break
                }
                if pendingData.startIndex != 0 {
                    pendingData = pendingData.isEmpty ? Data() : Data(pendingData)
                }
            }

            if let failure {
                continuation.finish(throwing: failure)
            } else {
                continuation.finish()
            }
        }

        /// Disconnects from the transport.
        ///
        /// This ends a read or a send that is waiting, stops the transport's threads and
        /// finishes the stream ``receive()`` returns. It leaves the descriptors open.
        public func disconnect() async {
            guard !isClosed else { return }
            isClosed = true
            guard isConnected else {
                messageContinuation.finish()
                return
            }
            isConnected = false
            closing.set()

            let reader = reader
            let writer = writer
            // `CancelSynchronousIo` only ends a call that has started, and a thread checks
            // `closing` before each call, so cancel until both threads are idle.
            while !(reader?.isIdle ?? true) || !(writer?.isIdle ?? true) {
                reader?.cancelIO()
                writer?.cancelIO()
                try? await Task.sleep(for: .milliseconds(1))
            }
            if activeSends > 0 {
                await withCheckedContinuation { continuation in
                    sendsDrained = continuation
                }
            }
            reader?.stop()
            writer?.stop()
            self.reader = nil
            self.writer = nil
            messageContinuation.finish()
            logger.debug("Transport disconnected")
        }

        /// Sends a message over the transport.
        ///
        /// Concurrent sends write their messages one at a time, in the order they were
        /// called. A send that started writing finishes its message even if its task is
        /// cancelled; only ``disconnect()`` ends it.
        ///
        /// - Throws: ``MCPError/connectionClosed`` after ``disconnect()``,
        ///   ``MCPError/notConnected`` before ``connect()``, `CancellationError` if the task
        ///   is cancelled before the message is written, or ``MCPError/transportError(_:)``
        ///   with the error of the write.
        public func send(_ message: Data, options: TransportSendOptions) async throws {
            guard !isClosed else {
                throw MCPError.connectionClosed
            }
            guard isConnected, let writer else {
                throw MCPError.notConnected
            }
            activeSends += 1
            defer {
                activeSends -= 1
                if activeSends == 0 {
                    sendsDrained?.resume()
                    sendsDrained = nil
                }
            }
            try await acquireOutput()
            defer { releaseOutput() }
            try Task.checkCancellation()
            guard isConnected else {
                throw MCPError.connectionClosed
            }

            let outputHandle = try Self.handle(of: output)
            var newlineTerminated = message
            newlineTerminated.append(UInt8(ascii: "\n"))
            let line = newlineTerminated
            try await withCheckedThrowingContinuation {
                (continuation: CheckedContinuation<Void, Swift.Error>) in
                writer.submit { [closing] in
                    continuation.resume(with: Self.write(line, to: outputHandle, closing: closing))
                }
            }
        }

        /// Writes all of `data` to `handle`. Runs on the writer thread.
        private static func write(
            _ data: Data, to handle: Win32Handle, closing: Closing
        ) -> Result<Void, Swift.Error> {
            data.withUnsafeBytes { buffer in
                var offset = 0
                while offset < buffer.count {
                    if closing.isSet {
                        return .failure(MCPError.connectionClosed)
                    }
                    var written: DWORD = 0
                    let chunk = DWORD(min(buffer.count - offset, Int(UInt32.max)))
                    let start = buffer.baseAddress! + offset
                    guard WriteFile(handle.value, start, chunk, &written, nil) else {
                        let error = GetLastError()
                        if closing.isSet {
                            return .failure(MCPError.connectionClosed)
                        }
                        // ERROR_NO_DATA or ERROR_BROKEN_PIPE: the reader closed the pipe.
                        return .failure(MCPError.transportError(Win32Error(code: error)))
                    }
                    offset += Int(written)
                }
                return .success(())
            }
        }

        /// Waits until no other send holds the output, then takes it.
        private func acquireOutput() async throws {
            guard isSending else {
                isSending = true
                return
            }
            let id = nextSendWaiterID
            nextSendWaiterID &+= 1
            try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation { continuation in
                    sendWaiters.append((id: id, continuation: continuation))
                }
            } onCancel: {
                Task { await self.cancelSendWaiter(id) }
            }
            if Task.isCancelled {
                releaseOutput()
                throw CancellationError()
            }
        }

        /// Hands the output to the oldest waiting send, or frees it.
        private func releaseOutput() {
            if sendWaiters.isEmpty {
                isSending = false
            } else {
                sendWaiters.removeFirst().continuation.resume()
            }
        }

        private func cancelSendWaiter(_ id: UInt64) {
            guard let index = sendWaiters.firstIndex(where: { $0.id == id }) else { return }
            sendWaiters.remove(at: index).continuation.resume(throwing: CancellationError())
        }

        /// Receives messages from the transport.
        ///
        /// Every call returns the same stream; iterate it from one task only. It finishes at
        /// the end of the input and at ``disconnect()``.
        public func receive() -> AsyncThrowingStream<Data, Swift.Error> {
            return messageStream
        }
    }

    /// A Win32 error code, from `GetLastError`.
    struct Win32Error: Swift.Error, CustomStringConvertible {
        let code: DWORD

        var description: String { "Win32 error \(code)" }
    }

    /// A Win32 handle the transport passes to its threads. The transport doesn't own it:
    /// the handles belong to the descriptors, which stay open until after ``disconnect()``.
    struct Win32Handle: @unchecked Sendable {
        let value: HANDLE
    }

    /// A flag that is set once.
    final class Closing: Sendable {
        private let value = Atomic(false)

        var isSet: Bool { value.load(ordering: .acquiring) }

        func set() { value.store(true, ordering: .releasing) }
    }

    /// A thread of its own that runs jobs one after another, so their blocking calls
    /// never hold a Swift concurrency thread. ``cancelIO()`` ends a blocking `ReadFile`
    /// or `WriteFile` a job is in.
    final class IOThread: @unchecked Sendable {
        private struct State {
            var jobs: [@Sendable () -> Void] = []
            var isRunningJob = false
            var isStopped = false
        }

        private final class Box {
            let thread: IOThread
            init(_ thread: IOThread) { self.thread = thread }
        }

        private let state = Mutex(State())
        /// Counts the jobs to run, and wakes the thread on ``stop()``.
        private let semaphore: HANDLE
        /// The thread, set once in `init` and closed by the thread when it exits.
        private var thread: HANDLE?

        init() throws {
            guard let semaphore = CreateSemaphoreW(nil, 0, LONG.max, nil) else {
                throw MCPError.transportError(Win32Error(code: GetLastError()))
            }
            self.semaphore = semaphore
            let box = Unmanaged.passRetained(Box(self))
            guard
                let thread = CreateThread(
                    nil, 0,
                    { parameter in
                        let box = Unmanaged<Box>.fromOpaque(parameter!).takeRetainedValue()
                        box.thread.run()
                        return 0
                    },
                    box.toOpaque(), 0, nil)
            else {
                box.release()
                CloseHandle(semaphore)
                throw MCPError.transportError(Win32Error(code: GetLastError()))
            }
            self.thread = thread
        }

        deinit {
            if let thread {
                CloseHandle(thread)
            }
            CloseHandle(semaphore)
        }

        /// Whether the thread has no job running or waiting.
        var isIdle: Bool {
            state.withLock { !$0.isRunningJob && $0.jobs.isEmpty }
        }

        func submit(_ job: @escaping @Sendable () -> Void) {
            state.withLock { $0.jobs.append(job) }
            ReleaseSemaphore(semaphore, 1, nil)
        }

        /// Ends a blocking call the thread is in. Does nothing when it isn't in one.
        func cancelIO() {
            if let thread {
                CancelSynchronousIo(thread)
            }
        }

        /// Lets the thread exit once its jobs are done.
        func stop() {
            state.withLock { $0.isStopped = true }
            ReleaseSemaphore(semaphore, 1, nil)
        }

        private func run() {
            while true {
                WaitForSingleObject(semaphore, INFINITE)
                let job: (@Sendable () -> Void)? = state.withLock { state in
                    if state.jobs.isEmpty {
                        return nil
                    }
                    state.isRunningJob = true
                    return state.jobs.removeFirst()
                }
                guard let job else {
                    if state.withLock({ $0.isStopped }) {
                        return
                    }
                    continue
                }
                job()
                state.withLock { $0.isRunningJob = false }
            }
        }
    }
#endif
