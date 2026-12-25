import UIKit
import SnapKit

/// 钉钉 corpId 的本地配置 + 跳转封装。
/// 只保存 corpId 到 UserDefaults；不联网、不上传。
enum WLocDingTalkConfig {
    private static let defaultsKey = "BoringLoc.dingtalk.corpId.v1"

    static var savedCorpId: String? {
        guard let value = UserDefaults.standard.string(forKey: defaultsKey)?
            .trimmingCharacters(in: .whitespacesAndNewlines), !value.isEmpty else { return nil }
        return value
    }

    static func save(corpId: String) {
        UserDefaults.standard.set(corpId, forKey: defaultsKey)
    }

    /// 完全按官方深链格式手工编码，避免 URLComponents 对 "://" 等字符不转义。
    static func linkURL(corpId: String) -> URL? {
        let inner = "https://attend.dingtalk.com/attend/index.html?corpId=\(corpId)&showmenu=false&dd_share=false&dd_progress=false"
        var allowed = CharacterSet.alphanumerics
        allowed.insert(charactersIn: "-._~")
        guard let encoded = inner.addingPercentEncoding(withAllowedCharacters: allowed) else { return nil }
        return URL(string: "dingtalk://dingtalkclient/page/link?url=\(encoded)")
    }

    static func openOrConfigure(from controller: UIViewController) {
        guard let corpId = savedCorpId else {
            let sheet = WLocDingTalkViewController()
            sheet.showsDoneButton = true
            let nav = UINavigationController(rootViewController: sheet)
            nav.modalPresentationStyle = .formSheet
            controller.present(nav, animated: true)
            return
        }
        openSaved(corpId: corpId, from: controller)
    }

    static func openSaved(corpId: String, from controller: UIViewController) {
        guard let url = linkURL(corpId: corpId) else { return }
        UIApplication.shared.open(url, options: [:]) { opened in
            guard !opened else { return }
            let alert = UIAlertController(title: "无法打开钉钉",
                                          message: "请确认已安装钉钉。若已安装，请复制链接到 Safari 打开。",
                                          preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "好", style: .default))
            controller.present(alert, animated: true)
        }
    }
}

final class WLocDingTalkViewController: UIViewController, UITextFieldDelegate {
    var showsDoneButton = false
    private let field = UITextField()
    private let statusLabel = UILabel()
    private let openButton = UIButton(type: .system)
    private let linkLabel = UILabel()

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "钉钉外勤"
        view.backgroundColor = .systemGroupedBackground
        if showsDoneButton {
            navigationItem.leftBarButtonItem = UIBarButtonItem(
                barButtonSystemItem: .done, target: self, action: #selector(close))
        }
        buildUI()
        field.text = WLocDingTalkConfig.savedCorpId
        updateUI()
    }

    private func buildUI() {
        let scroll = UIScrollView()
        view.addSubview(scroll)
        scroll.snp.makeConstraints { make in make.edges.equalTo(view.safeAreaLayoutGuide) }

        let stack = UIStackView()
        stack.axis = .vertical
        stack.spacing = 14
        scroll.addSubview(stack)
        stack.snp.makeConstraints { make in
            make.edges.equalTo(scroll.contentLayoutGuide).inset(20)
            make.width.equalTo(scroll.frameLayoutGuide).offset(-40)
        }

        let intro = makeLabel("保存企业 corpId 后，可一键在钉钉中打开外勤打卡页面。",
                              size: 15, color: .secondaryLabel)
        stack.addArrangedSubview(intro)

        let tip = makeLabel("corpId 会保存在本机，只用于拼接钉钉深链；本应用不发送网络请求。",
                            size: 12, color: .secondaryLabel)
        stack.addArrangedSubview(tip)

        field.placeholder = "请输入企业 corpId（例如 dingxxxxxxxx）"
        field.borderStyle = .roundedRect
        field.font = .systemFont(ofSize: 16)
        field.autocapitalizationType = .none
        field.autocorrectionType = .no
        field.keyboardType = .asciiCapable
        field.returnKeyType = .done
        field.delegate = self
        field.textContentType = .none
        stack.addArrangedSubview(field)

        let saveButton = UIButton(type: .system)
        saveButton.setTitle("保存 corpId 配置", for: .normal)
        saveButton.titleLabel?.font = .systemFont(ofSize: 16, weight: .semibold)
        saveButton.backgroundColor = .systemBlue
        saveButton.tintColor = .white
        saveButton.layer.cornerRadius = 12
        saveButton.contentEdgeInsets = UIEdgeInsets(top: 12, left: 16, bottom: 12, right: 16)
        saveButton.addTarget(self, action: #selector(saveCorpId), for: .touchUpInside)
        stack.addArrangedSubview(saveButton)

        statusLabel.font = .systemFont(ofSize: 14, weight: .medium)
        statusLabel.textColor = .secondaryLabel
        statusLabel.numberOfLines = 0
        stack.addArrangedSubview(statusLabel)

        openButton.setTitle("打开钉钉外勤页面", for: .normal)
        openButton.titleLabel?.font = .systemFont(ofSize: 16, weight: .semibold)
        openButton.backgroundColor = .systemGreen
        openButton.tintColor = .white
        openButton.layer.cornerRadius = 12
        openButton.contentEdgeInsets = UIEdgeInsets(top: 13, left: 16, bottom: 13, right: 16)
        openButton.addTarget(self, action: #selector(openDingTalk), for: .touchUpInside)
        stack.addArrangedSubview(openButton)

        let title = makeLabel("即将打开的链接（已保存后显示）", size: 12, color: .secondaryLabel)
        stack.addArrangedSubview(title)
        linkLabel.font = .monospacedSystemFont(ofSize: 11, weight: .regular)
        linkLabel.textColor = .secondaryLabel
        linkLabel.numberOfLines = 0
        stack.addArrangedSubview(linkLabel)
    }

    private func makeLabel(_ text: String, size: CGFloat, color: UIColor) -> UILabel {
        let label = UILabel()
        label.text = text
        label.font = .systemFont(ofSize: size)
        label.textColor = color
        label.numberOfLines = 0
        return label
    }

    private func updateUI() {
        let saved = WLocDingTalkConfig.savedCorpId
        statusLabel.text = saved.map { "已保存：\($0)" } ?? "尚未保存 corpId"
        statusLabel.textColor = saved == nil ? .systemOrange : .secondaryLabel
        openButton.isEnabled = saved != nil
        openButton.alpha = saved == nil ? 0.45 : 1.0
        linkLabel.text = saved.flatMap { WLocDingTalkConfig.linkURL(corpId: $0)?.absoluteString } ?? "—"
    }

    @objc private func saveCorpId() {
        let id = (field.text ?? "").trimmingCharacters(in: .whitespacesAndNewlines)
        guard !id.isEmpty else {
            showAlert("请输入 corpId", "请填写企业链接里的 corpId 后再保存。")
            return
        }
        WLocDingTalkConfig.save(corpId: id)
        field.resignFirstResponder()
        updateUI()
    }

    @objc private func openDingTalk() {
        guard let corpId = WLocDingTalkConfig.savedCorpId else {
            showAlert("请先保存 corpId", "保存企业 corpId 配置后才能打开钉钉打卡页面。")
            return
        }
        WLocDingTalkConfig.openSaved(corpId: corpId, from: self)
    }

    @objc private func close() {
        dismiss(animated: true)
    }

    private func showAlert(_ title: String, _ message: String) {
        let alert = UIAlertController(title: title, message: message, preferredStyle: .alert)
        alert.addAction(UIAlertAction(title: "好", style: .default))
        present(alert, animated: true)
    }

    func textFieldShouldReturn(_ textField: UITextField) -> Bool {
        textField.resignFirstResponder()
        return true
    }
}
