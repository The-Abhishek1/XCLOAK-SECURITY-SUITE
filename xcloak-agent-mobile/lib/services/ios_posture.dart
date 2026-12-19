import 'package:flutter/services.dart';

/// Reads native iOS security posture and Keychain-backed device identity
/// exposed by ios/Runner/AppDelegate.swift on channel `com.xcloak.agent/ios_posture`.
class IosPosture {
  static const _channel = MethodChannel('com.xcloak.agent/ios_posture');

  static Future<String?> deviceIdentity() async {
    try {
      return await _channel.invokeMethod<String>('deviceIdentity');
    } on PlatformException {
      return null;
    } on MissingPluginException {
      return null;
    }
  }

  static Future<Map<String, dynamic>> read() async {
    try {
      return await _channel.invokeMapMethod<String, dynamic>('read') ?? {};
    } on PlatformException {
      return {};
    } on MissingPluginException {
      return {};
    }
  }
}
