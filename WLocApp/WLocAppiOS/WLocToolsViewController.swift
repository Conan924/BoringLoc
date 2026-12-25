import UIKit

/// Reloc 风格的「工具」tab：把原来藏在 ··· 菜单里的入口全部摆到明面上。
final class WLocToolsViewController: UIViewController, UITableViewDataSource, UITableViewDelegate {
    private enum ToolAction { case favorites, coordinate, tutorial, locationSettings, dingTalk, about }
    private struct ToolRow { let title: String; let subtitle: String; let icon: String; let action: ToolAction }

    weak var mapController: WLocMapViewController?
    private let tableView = UITableView(frame: .zero, style: .insetGrouped)

    private let sections: [[ToolRow]] = [
        [
            ToolRow(title: "收藏夹", subtitle: "收藏常用位置，点一下快速跳转", icon: "star.fill", action: .favorites),
            ToolRow(title: "输入经纬度", subtitle: "手动输入 WGS‑84 / GCJ‑02 / BD‑09 坐标", icon: "square.and.pencil", action: .coordinate),
        ],
        [
            ToolRow(title: "使用教程", subtitle: "锁定、刷新定位和恢复真实位置的步骤", icon: "book.closed.fill", action: .tutorial),
            ToolRow(title: "定位服务设置", subtitle: "尝试直达系统「定位服务」开关页", icon: "location.circle.fill", action: .locationSettings),
        ],
        [
            ToolRow(title: "钉钉外勤打卡", subtitle: "保存企业 corpId 后跳转钉钉打卡页面", icon: "link.circle.fill", action: .dingTalk),
        ],
        [
            ToolRow(title: "关于 BoringLoc", subtitle: "BoringSSL 网络定位复活版", icon: "info.circle.fill", action: .about),
        ],
    ]

    override func viewDidLoad() {
        super.viewDidLoad()
        title = "工具"
        navigationItem.largeTitleDisplayMode = .always
        navigationController?.navigationBar.prefersLargeTitles = true
        view.backgroundColor = .systemGroupedBackground

        tableView.translatesAutoresizingMaskIntoConstraints = false
        tableView.dataSource = self
        tableView.delegate = self
        tableView.backgroundColor = .clear
        tableView.register(UITableViewCell.self, forCellReuseIdentifier: "tool")
        view.addSubview(tableView)
        NSLayoutConstraint.activate([
            tableView.topAnchor.constraint(equalTo: view.safeAreaLayoutGuide.topAnchor),
            tableView.leadingAnchor.constraint(equalTo: view.leadingAnchor),
            tableView.trailingAnchor.constraint(equalTo: view.trailingAnchor),
            tableView.bottomAnchor.constraint(equalTo: view.bottomAnchor),
        ])
        tableView.tableHeaderView = makeHeader()
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        guard let header = tableView.tableHeaderView else { return }
        let size = header.systemLayoutSizeFitting(
            CGSize(width: tableView.bounds.width, height: UIView.layoutFittingCompressedSize.height),
            withHorizontalFittingPriority: .required,
            verticalFittingPriority: .fittingSizeLevel)
        if abs(header.frame.height - size.height) > 0.5 {
            header.frame.size = CGSize(width: tableView.bounds.width, height: size.height)
            tableView.tableHeaderView = header
        }
    }

    private func makeHeader() -> UIView {
        let header = UIView(frame: CGRect(x: 0, y: 0, width: 320, height: 120))
        let title = UILabel()
        title.translatesAutoresizingMaskIntoConstraints = false
        title.text = "BoringLoc"
        title.font = .systemFont(ofSize: 28, weight: .bold)
        title.textColor = .label

        let subtitle = UILabel()
        subtitle.translatesAutoresizingMaskIntoConstraints = false
        subtitle.text = "用 CVE‑2026‑114015 的畸形证书链，让 PacketTunnel 本地代理重新改写 gs-loc 网络定位。"
        subtitle.font = .systemFont(ofSize: 14)
        subtitle.textColor = .secondaryLabel
        subtitle.numberOfLines = 0

        let badge = UILabel()
        badge.translatesAutoresizingMaskIntoConstraints = false
        badge.text = "BoringSSL 复活版 · iOS ≥ 16 · 需未修复系统"
        badge.font = .systemFont(ofSize: 12, weight: .medium)
        badge.textColor = .secondaryLabel

        header.addSubview(title); header.addSubview(subtitle); header.addSubview(badge)
        NSLayoutConstraint.activate([
            title.topAnchor.constraint(equalTo: header.topAnchor, constant: 18),
            title.leadingAnchor.constraint(equalTo: header.leadingAnchor, constant: 20),
            subtitle.topAnchor.constraint(equalTo: title.bottomAnchor, constant: 6),
            subtitle.leadingAnchor.constraint(equalTo: title.leadingAnchor),
            subtitle.trailingAnchor.constraint(equalTo: header.trailingAnchor, constant: -20),
            badge.topAnchor.constraint(equalTo: subtitle.bottomAnchor, constant: 8),
            badge.leadingAnchor.constraint(equalTo: title.leadingAnchor),
            badge.bottomAnchor.constraint(equalTo: header.bottomAnchor, constant: -12),
        ])
        return header
    }

    func numberOfSections(in tableView: UITableView) -> Int { sections.count }
    func tableView(_ tableView: UITableView, numberOfRowsInSection section: Int) -> Int { sections[section].count }

    func tableView(_ tableView: UITableView, cellForRowAt indexPath: IndexPath) -> UITableViewCell {
        let cell = tableView.dequeueReusableCell(withIdentifier: "tool", for: indexPath)
        let row = sections[indexPath.section][indexPath.row]
        var content = cell.defaultContentConfiguration()
        content.text = row.title
        content.secondaryText = row.subtitle
        content.image = UIImage(systemName: row.icon)
        content.imageProperties.tintColor = .systemBlue
        content.textProperties.font = .systemFont(ofSize: 16, weight: .medium)
        content.secondaryTextProperties.font = .systemFont(ofSize: 12)
        cell.contentConfiguration = content
        cell.accessoryType = .disclosureIndicator
        return cell
    }

    func tableView(_ tableView: UITableView, didSelectRowAt indexPath: IndexPath) {
        tableView.deselectRow(at: indexPath, animated: true)
        let action = sections[indexPath.section][indexPath.row].action
        switch action {
        case .dingTalk:
            navigationController?.pushViewController(WLocDingTalkViewController(), animated: true)
        case .about:
            let alert = UIAlertController(
                title: "BoringLoc",
                message: "BoringSSL 网络定位复活版\n\n通过 CVE‑2026‑114015 畸形叶证书链与 PacketTunnel 本地 HTTPS 代理改写 gs-loc 定位响应。\n\n仅影响 Wi‑Fi / 基站网络定位，不是 GPS。仅限未修复 CVE 的授权研究与测试设备。",
                preferredStyle: .alert)
            alert.addAction(UIAlertAction(title: "好", style: .default))
            present(alert, animated: true)
        case .favorites, .coordinate, .tutorial, .locationSettings:
            // 这些页面原本由地图控制器弹出；先切回「定位」tab 再弹，避免在 tab 之外 present。
            tabBarController?.selectedIndex = 0
            DispatchQueue.main.async { [weak self] in
                guard let map = self?.mapController else { return }
                switch action {
                case .favorites: map.openFavorites()
                case .coordinate: map.openCoordinateInput()
                case .tutorial: map.openTutorial()
                case .locationSettings: map.openLocationSettings()
                default: break
                }
            }
        }
    }
}
