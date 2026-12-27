import Foundation

#if os(iOS)
  import Security

  /// Keeps the profile, which contains the device's private key, in the keychain. The access group
  /// is the only one in the entitlements of the app and the extension, and therefore the default.
  /// The app only deletes the item; it never reads it.
  enum ProfileStore {
    private static let item: [CFString: Any] = [
      kSecClass: kSecClassGenericPassword,
      kSecAttrService: "com.rainchan.simplevpn",
      kSecAttrAccount: "profile",
      kSecAttrSynchronizable: false,
    ]

    /// Nil if there is none. Throws while the device was not unlocked since it started.
    static func load() throws -> String? {
      var query = item
      query[kSecReturnData] = true
      var result: CFTypeRef?
      let status = SecItemCopyMatching(query as CFDictionary, &result)
      if status == errSecItemNotFound { return nil }
      try check(status)
      return (result as? Data).map { String(decoding: $0, as: UTF8.self) }
    }

    static func save(_ profile: String) throws {
      let value: [CFString: Any] = [
        kSecValueData: Data(profile.utf8),
        kSecAttrAccessible: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      ]
      let status = SecItemUpdate(item as CFDictionary, value as CFDictionary)
      if status != errSecItemNotFound { return try check(status) }
      try check(SecItemAdd(item.merging(value) { $1 } as CFDictionary, nil))
    }

    static func delete() throws {
      let status = SecItemDelete(item as CFDictionary)
      if status != errSecItemNotFound { try check(status) }
    }

    private static func check(_ status: OSStatus) throws {
      if status != errSecSuccess { throw NSError(domain: NSOSStatusErrorDomain, code: Int(status)) }
    }
  }
#else
  /// Keeps the profile, which contains the device's private key, in a file of the system
  /// extension's container below /var/root that only root can read.
  ///
  /// The extension runs as root outside of any login session, so it has no data protection
  /// keychain. The System keychain would not be safer, because its key is a file that root can
  /// read as well, and it lies outside of the extension's sandbox. FileVault encrypts either.
  enum ProfileStore {
    private static func file() throws -> URL {
      let support = try FileManager.default.url(
        for: .applicationSupportDirectory, in: .userDomainMask, appropriateFor: nil, create: true)
      return support.appendingPathComponent("Tunnel", isDirectory: true).appendingPathComponent("profile.json")
    }

    static func load() throws -> String? {
      do {
        return try String(contentsOf: file(), encoding: .utf8)
      } catch CocoaError.fileReadNoSuchFile {
        return nil
      }
    }

    static func save(_ profile: String) throws {
      let file = try file()
      var folder = file.deletingLastPathComponent()
      // The folder protects the file from the moment it is created.
      try FileManager.default.createDirectory(
        at: folder, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
      var values = URLResourceValues()
      values.isExcludedFromBackup = true
      try folder.setResourceValues(values)
      try Data(profile.utf8).write(to: file, options: .atomic)
      try FileManager.default.setAttributes([.posixPermissions: 0o600], ofItemAtPath: file.path)
    }

    static func delete() throws {
      do {
        try FileManager.default.removeItem(at: file())
      } catch CocoaError.fileNoSuchFile {}
    }
  }
#endif
