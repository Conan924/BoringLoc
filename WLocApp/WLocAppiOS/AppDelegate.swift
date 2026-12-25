import IQKeyboardManagerSwift
import UIKit

@UIApplicationMain
final class AppDelegate: UIResponder, UIApplicationDelegate {
    var window: UIWindow?
    private weak var mapController: WLocMapViewController?

    func application(
        _ application: UIApplication,
        didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
    ) -> Bool {
        IQKeyboardManager.shared.enable = true
        AppWLocUtils.debugLog("\(AppWLocConfig.displayName) App 启动签名信息 \(AppWLocConfig.signingDiagnostics)")

        let window = UIWindow(frame: UIScreen.main.bounds)
        let controller = WLocMapViewController()
        mapController = controller

        // Reloc 风格三 tab：定位 / 工具 / 日志。把原来 ··· 菜单里的入口全部搬到明面上。
        let mapNav = UINavigationController(rootViewController: controller)
        mapNav.tabBarItem = UITabBarItem(title: "定位", image: UIImage(systemName: "location.north.circle.fill"), tag: 0)

        let tools = WLocToolsViewController()
        tools.mapController = controller
        let toolsNav = UINavigationController(rootViewController: tools)
        toolsNav.tabBarItem = UITabBarItem(title: "工具", image: UIImage(systemName: "square.grid.2x2.fill"), tag: 1)

        let logs = WLocDebugLogViewController()
        logs.showsDoneButton = false
        let logsNav = UINavigationController(rootViewController: logs)
        logsNav.tabBarItem = UITabBarItem(title: "日志", image: UIImage(systemName: "waveform.path.ecg"), tag: 2)

        let tabs = UITabBarController()
        tabs.viewControllers = [mapNav, toolsNav, logsNav]
        tabs.tabBar.tintColor = UIColor(red: 0.06, green: 0.35, blue: 0.95, alpha: 1)
        window.rootViewController = tabs
        window.makeKeyAndVisible()
        self.window = window

        if let url = launchOptions?[.url] as? URL {
            controller.handleDeepLink(url)
        }
        return true
    }

    func application(
        _ app: UIApplication,
        open url: URL,
        options: [UIApplication.OpenURLOptionsKey: Any] = [:]
    ) -> Bool {
        mapController?.handleDeepLink(url) ?? false
    }

    func applicationWillTerminate(_ application: UIApplication) {
//        mapController?.disconnectVPNForAppTermination()
    }
}
