import Cocoa
import FlutterMacOS

@main
class AppDelegate: FlutterAppDelegate {
  override func applicationShouldTerminateAfterLastWindowClosed(_ sender: NSApplication) -> Bool {
    return true
  }

  override func applicationSupportsSecureRestorableState(_ app: NSApplication) -> Bool {
    return true
  }

  @IBAction func removeSystemExtension(_ sender: Any?) {
    let question = NSAlert()
    question.messageText = "卸载系统扩展？"
    question.informativeText = "会断开 VPN、退出登录，并删除 VPN 配置。删除应用之前请先执行这一步。"
    question.addButton(withTitle: "卸载")
    question.addButton(withTitle: "取消")
    guard question.runModal() == .alertFirstButtonReturn else { return }
    (mainFlutterWindow as? MainFlutterWindow)?.tunnelHost?.uninstall { result in
      let answer = NSAlert()
      switch result {
      case .success:
        answer.messageText = "系统扩展已卸载"
      case .failure:
        answer.alertStyle = .warning
        answer.messageText = "卸载没有完成"
        answer.informativeText = "请重启电脑后再试。"
      }
      answer.runModal()
    }
  }
}
