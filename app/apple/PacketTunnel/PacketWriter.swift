import Foundation

/// Collects the core's packets while earlier ones are being written. A single packet leaves at
/// once, and a busy download shares one call among many, without a timer.
final class PacketWriter {
  typealias Write = ([Data], [NSNumber]) -> Void

  /// Like the queue of a network interface: beyond it packets are lost and TCP repeats them. It
  /// limits the memory of the iOS extension to about 9 MB.
  static let capacity = 1024

  private let queue: DispatchQueue
  private let write: Write
  private let lock = NSLock()
  private var packets: [Data] = []
  private var protocols: [NSNumber] = []
  private var scheduled = false

  init(queue: DispatchQueue, write: @escaping Write) {
    self.queue = queue
    self.write = write
  }

  func push(_ bytes: UnsafePointer<UInt8>, _ length: Int) {
    guard length > 0 else { return }
    let packet = Data(bytes: bytes, count: length)
    let family = NSNumber(value: bytes[0] >> 4 == 6 ? AF_INET6 : AF_INET)
    lock.lock()
    defer { lock.unlock() }
    guard packets.count < Self.capacity else { return }
    packets.append(packet)
    protocols.append(family)
    if !scheduled {
      scheduled = true
      queue.async { self.flush() }
    }
  }

  private func flush() {
    lock.lock()
    let (packets, protocols) = (self.packets, self.protocols)
    self.packets = []
    self.protocols = []
    scheduled = false
    lock.unlock()
    write(packets, protocols)
  }
}
