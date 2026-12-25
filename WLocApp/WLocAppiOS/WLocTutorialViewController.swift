import UIKit
import SnapKit

/// BoringSSL 模式的使用说明：不再需要安装 DNS 描述文件或根证书。
final class WLocTutorialViewController: UIViewController {
    private let stack = UIStackView()

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "使用教程"
        view.backgroundColor = .white
        navigationItem.rightBarButtonItem = UIBarButtonItem(
            barButtonSystemItem: .done, target: self, action: #selector(close))
        buildContent()
    }

    private func buildContent() {
        let scrollView = UIScrollView()
        view.addSubview(scrollView)
        scrollView.snp.makeConstraints { make in
            make.edges.equalToSuperview()
        }

        stack.axis = .vertical
        stack.spacing = 14
        scrollView.addSubview(stack)
        stack.snp.makeConstraints { make in
            make.edges.equalTo(scrollView.contentLayoutGuide).inset(18)
            make.width.equalTo(scrollView.frameLayoutGuide).offset(-36)
        }

        addTitle("一、选择位置")
        addStep("回到地图页，搜索地点或拖动地图到目标位置。")
        addStep("如需设置海拔、水平精度和垂直精度，点击锁定按钮右侧的滑杆图标（高级锁定）。")

        addTitle("二、锁定位置")
        addStep("点击“锁定位置”，系统会启动 \(AppWLocConfig.displayName) 本地 VPN 和 BoringSSL 代理。")
        addStep("本版本不需要安装根证书、Wi‑Fi 手动代理或 DNS 描述文件。")

        addTitle("三、刷新定位")
        addStep("进入“设置 → 隐私与安全性 → 定位服务”，关闭后等待 2 秒再重新开启。")
        addStep("只影响 Wi‑Fi / 基站网络定位；GPS 信号强时仍可能回到真实位置。")

        addTitle("四、恢复真实位置")
        addStep("点击锁定按钮右侧的回转箭头图标（还原定位），先关闭 VPN，再关开系统定位服务。")
        addStep("BoringSSL 模式需要尚未修复 CVE-2026-114015 的 iOS 系统。")

        addTitle("兼容提示")
        addStep("受信任资产版本 1014 / 33 只会阻止自签 CA 的旧代理；BoringLoc 使用畸形叶证书链，不需要信任自签根证书。")
    }

    private func addTitle(_ text: String) {
        let label = UILabel()
        label.text = text
        label.font = .systemFont(ofSize: 20, weight: .bold)
        label.textColor = .black
        label.numberOfLines = 0
        stack.addArrangedSubview(label)
    }

    private func addStep(_ text: String) {
        let label = UILabel()
        label.text = text
        label.font = .systemFont(ofSize: 15)
        label.textColor = .darkGray
        label.numberOfLines = 0
        stack.addArrangedSubview(label)
    }

    @objc private func close() {
        dismiss(animated: true)
    }
}
