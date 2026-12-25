use_frameworks!

workspace 'WLocApp'
project 'WLocApp.xcodeproj'

target 'WLocApp-iOS' do
  platform :ios, '16.0'
  pod 'SwiftProtobuf', '1.38.1'
  pod 'SnapKit', '5.6.0'
  pod 'IQKeyboardManagerSwift', '6.5.16'
  pod 'GCDWebServer', '~> 3.5'
end

target 'WLocTunnel-iOS' do
  platform :ios, '16.0'
  pod 'SwiftProtobuf', '1.38.1'
end

post_install do |installer|
  installer.pods_project.targets.each do |target|
    target.build_configurations.each do |config|
      config.build_settings['IPHONEOS_DEPLOYMENT_TARGET'] = '16.0'
    end
  end
end
