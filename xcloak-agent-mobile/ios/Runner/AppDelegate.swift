import CryptoKit
import Darwin
import Flutter
import LocalAuthentication
import Security
import UIKit

@main
@objc class AppDelegate: FlutterAppDelegate {
  private var deepLinkChannel: FlutterMethodChannel?
  private var initialEnrollUri: String?

  override func application(
    _ application: UIApplication,
    didFinishLaunchingWithOptions launchOptions: [UIApplication.LaunchOptionsKey: Any]?
  ) -> Bool {
    GeneratedPluginRegistrant.register(with: self)

    if let launchURL = launchOptions?[.url] as? URL,
       launchURL.scheme?.lowercased() == "xcloak" {
      initialEnrollUri = launchURL.absoluteString
    }

    if let controller = window?.rootViewController as? FlutterViewController {
      let postureChannel = FlutterMethodChannel(
        name: "com.xcloak.agent/ios_posture",
        binaryMessenger: controller.binaryMessenger
      )
      postureChannel.setMethodCallHandler { [weak self] call, result in
        guard let self = self else {
          result(nil)
          return
        }
        switch call.method {
        case "deviceIdentity":
          result(self.loadOrCreateDeviceIdentity())
        case "read":
          result(self.readPosture())
        default:
          result(FlutterMethodNotImplemented)
        }
      }

      let linkChannel = FlutterMethodChannel(
        name: "com.xcloak.agent/deep_link",
        binaryMessenger: controller.binaryMessenger
      )
      linkChannel.setMethodCallHandler { [weak self] call, result in
        guard let self = self else {
          result(nil)
          return
        }
        if call.method == "getInitialEnrollUri" {
          let uri = self.initialEnrollUri
          self.initialEnrollUri = nil
          result(uri)
        } else {
          result(FlutterMethodNotImplemented)
        }
      }
      self.deepLinkChannel = linkChannel
    }

    return super.application(application, didFinishLaunchingWithOptions: launchOptions)
  }

  override func application(
    _ app: UIApplication,
    open url: URL,
    options: [UIApplication.OpenURLOptionsKey: Any] = [:]
  ) -> Bool {
    if url.scheme?.lowercased() == "xcloak" {
      let uri = url.absoluteString
      initialEnrollUri = uri
      deepLinkChannel?.invokeMethod("onEnrollUri", arguments: uri)
      return true
    }
    return super.application(app, open: url, options: options)
  }

  // MARK: - Stable Keychain-backed iOS Device Identity (ios-v1:<64 hex>)

  private func loadOrCreateDeviceIdentity() -> String {
    let service = "com.xcloak.agent"
    let account = "device_identity_v1"

    let query: [String: Any] = [
      kSecClass as String: kSecClassGenericPassword,
      kSecAttrService as String: service,
      kSecAttrAccount as String: account,
      kSecReturnData as String: true,
      kSecMatchLimit as String: kSecMatchLimitOne,
    ]

    var item: CFTypeRef?
    let status = SecItemCopyMatching(query as CFDictionary, &item)
    if status == errSecSuccess,
       let data = item as? Data,
       let existing = String(data: data, encoding: .utf8),
       existing.hasPrefix("ios-v1:"),
       existing.count == 71 {
      return existing
    }

    let seed = "\(UUID().uuidString):\(UIDevice.current.identifierForVendor?.uuidString ?? "")"
    let digest = SHA256.hash(data: Data(seed.utf8))
    let hex = digest.map { String(format: "%02x", $0) }.joined()
    let identity = "ios-v1:\(hex)"

    if let encoded = identity.data(using: .utf8) {
      let deleteQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
      ]
      SecItemDelete(deleteQuery as CFDictionary)

      let addQuery: [String: Any] = [
        kSecClass as String: kSecClassGenericPassword,
        kSecAttrService as String: service,
        kSecAttrAccount as String: account,
        kSecValueData as String: encoded,
        kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
      ]
      SecItemAdd(addQuery as CFDictionary, nil)
    }

    return identity
  }

  // MARK: - Native iOS Security Posture

  private func readPosture() -> [String: Any] {
    let device = UIDevice.current
    let wasMonitoring = device.isBatteryMonitoringEnabled
    if !wasMonitoring {
      device.isBatteryMonitoringEnabled = true
    }
    let rawBattery = device.batteryLevel
    let batteryLevel = rawBattery >= 0 ? Int((rawBattery * 100.0).rounded()) : -1
    let batteryCharging = (device.batteryState == .charging || device.batteryState == .full)
    if !wasMonitoring {
      device.isBatteryMonitoringEnabled = false
    }

    let authContext = LAContext()
    let hasPasscode = authContext.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil)
    let bioContext = LAContext()
    let biometricEnrolled = bioContext.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil)

    let (storageTotalGb, storageFreeGb) = readStorageGb()
    let ramTotalMb = Int(ProcessInfo.processInfo.physicalMemory / (1024 * 1024))

    return [
      // iOS hardware Data Protection is active whenever a device passcode is set.
      "is_encrypted": hasPasscode,
      "has_passcode": hasPasscode,
      "biometric_enrolled": biometricEnrolled,
      "is_jailbroken": checkJailbreakHeuristics(),
      "battery_level": batteryLevel,
      "battery_charging": batteryCharging,
      "storage_total_gb": storageTotalGb,
      "storage_free_gb": storageFreeGb,
      "ram_total_mb": ramTotalMb,
      "vpn_active": isVpnInterfaceActive(),
    ]
  }

  private func readStorageGb() -> (Double, Double) {
    let homeURL = URL(fileURLWithPath: NSHomeDirectory())
    do {
      let values = try homeURL.resourceValues(forKeys: [
        .volumeTotalCapacityKey,
        .volumeAvailableCapacityForImportantUsageKey,
        .volumeAvailableCapacityKey,
      ])
      let totalBytes = Double(values.volumeTotalCapacity ?? 0)
      let freeBytes: Double
      if let important = values.volumeAvailableCapacityForImportantUsage, important > 0 {
        freeBytes = Double(important)
      } else {
        freeBytes = Double(values.volumeAvailableCapacity ?? 0)
      }
      return (totalBytes / 1_000_000_000.0, freeBytes / 1_000_000_000.0)
    } catch {
      return (0.0, 0.0)
    }
  }

  private func checkJailbreakHeuristics() -> Bool {
    #if targetEnvironment(simulator)
    return false
    #else
    let suspiciousPaths = [
      "/Applications/Cydia.app",
      "/Applications/Sileo.app",
      "/Applications/Zebra.app",
      "/Library/MobileSubstrate/MobileSubstrate.dylib",
      "/bin/bash",
      "/usr/sbin/sshd",
      "/etc/apt",
      "/private/var/lib/apt",
      "/private/var/jb",
      "/var/jb/usr/bin/su",
    ]
    let fm = FileManager.default
    for path in suspiciousPaths {
      if fm.fileExists(atPath: path) {
        return true
      }
    }
    let probePath = "/private/xcloak_jb_probe_\(UUID().uuidString)"
    do {
      try "1".write(toFile: probePath, atomically: true, encoding: .utf8)
      try? fm.removeItem(atPath: probePath)
      return true
    } catch {
      return false
    }
    #endif
  }

  private func isVpnInterfaceActive() -> Bool {
    var ifaddr: UnsafeMutablePointer<ifaddrs>?
    guard getifaddrs(&ifaddr) == 0, let firstAddr = ifaddr else {
      return false
    }
    defer { freeifaddrs(ifaddr) }

    var ptr: UnsafeMutablePointer<ifaddrs>? = firstAddr
    while let current = ptr {
      let flags = Int32(current.pointee.ifa_flags)
      let isUp = (flags & IFF_UP) != 0 && (flags & IFF_RUNNING) != 0
      if isUp, let namePtr = current.pointee.ifa_name {
        let name = String(cString: namePtr)
        if name.hasPrefix("ipsec") || name.hasPrefix("ppp") || name.hasPrefix("tap") || name.hasPrefix("tun") {
          return true
        }
        if name.hasPrefix("utun"), let addr = current.pointee.ifa_addr {
          let family = addr.pointee.sa_family
          if family == UInt8(AF_INET) {
            return true
          }
        }
      }
      ptr = current.pointee.ifa_next
    }
    return false
  }
}
