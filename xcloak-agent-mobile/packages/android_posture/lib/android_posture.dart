import 'package:flutter/services.dart';

class AndroidPosture {
  static const _channel = MethodChannel('xcloak.agent/posture');
  static const _installerChannel = MethodChannel('xcloak.agent/app_installers');

  static Future<Map<String, String>> appInstallers(
    List<String> packageNames,
  ) async {
    if (packageNames.isEmpty) return {};
    try {
      return await _installerChannel.invokeMapMethod<String, String>(
            'read',
            packageNames,
          ) ??
          {};
    } on PlatformException {
      return {};
    } on MissingPluginException {
      return {};
    }
  }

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
