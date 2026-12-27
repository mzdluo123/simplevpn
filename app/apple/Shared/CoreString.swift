import Tunnel

/// Copies and frees a string returned by the core.
func coreString(_ text: UnsafeMutablePointer<CChar>?) -> String? {
  guard let text else { return nil }
  defer { tunnel_free(text) }
  return String(cString: text)
}
