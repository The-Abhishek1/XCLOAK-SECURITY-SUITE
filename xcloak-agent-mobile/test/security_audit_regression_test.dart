import 'package:flutter_test/flutter_test.dart';
import 'package:xcloak_agent/services/url_validator.dart';

void main() {
  group('Server URL strict validation (HIGH-13 / MED-12)', () {
    test('allows valid https URLs in both debug and release modes', () {
      expect(validateServerUrl('https://xcloak.example.com', releaseMode: true), isNull);
      expect(validateServerUrl('https://xcloak.example.com:8443', releaseMode: true), isNull);
      expect(validateServerUrl('https://xcloak.example.com/', releaseMode: true), isNull);
    });

    test('blocks http loopback in release mode and allows only in debug mode', () {
      expect(validateServerUrl('http://localhost:8080', releaseMode: false), isNull);
      expect(validateServerUrl('http://127.0.0.1:8080', releaseMode: false), isNull);
      expect(validateServerUrl('http://10.0.2.2:8080', releaseMode: false), isNull);

      expect(validateServerUrl('http://localhost:8080', releaseMode: true), isNotNull);
      expect(validateServerUrl('http://127.0.0.1:8080', releaseMode: true), isNotNull);
      expect(validateServerUrl('http://10.0.2.2:8080', releaseMode: true), isNotNull);
      expect(validateServerUrl('http://192.168.1.50:8080', releaseMode: false), isNotNull);
    });

    test('rejects userInfo, query strings, fragments, and non-empty paths', () {
      expect(validateServerUrl('https://user:pass@xcloak.example.com', releaseMode: true), isNotNull);
      expect(validateServerUrl('https://xcloak.example.com?foo=bar', releaseMode: true), isNotNull);
      expect(validateServerUrl('https://xcloak.example.com#frag', releaseMode: true), isNotNull);
      expect(validateServerUrl('https://xcloak.example.com/subpath', releaseMode: true), isNotNull);
    });
  });

  group('xcloak://enroll deep-link & QR parsing (HIGH-13)', () {
    test('requires exact xcloak scheme and enroll host', () {
      expect(isEnrollDeepLinkUri('xcloak://enroll?server=https://xcloak.example.com&token=abc'), isTrue);
      expect(isEnrollDeepLinkUri('xcloak://enroll.attacker.com?server=https://evil.com'), isFalse);
      expect(isEnrollDeepLinkUri('https://enroll?server=https://evil.com'), isFalse);
    });

    test('rejects deep-link with invalid server parameter', () {
      expect(
        parseEnrollDeepLink('xcloak://enroll?server=http://evil.com&token=t1', releaseMode: true),
        isNull,
      );
      expect(
        parseEnrollDeepLink('xcloak://enroll?server=https://xcloak.example.com/evil&token=t1', releaseMode: true),
        isNull,
      );
      final valid = parseEnrollDeepLink(
        'xcloak://enroll?server=https://xcloak.example.com&token=xck-123',
        releaseMode: true,
      );
      expect(valid, isNotNull);
      expect(valid!.server, 'https://xcloak.example.com');
      expect(valid.token, 'xck-123');
    });
  });

  group('MDM update_agent apk_url validation (MED-13)', () {
    test('allows https on enrolled server origin or github allowlist', () {
      expect(
        validateApkUpdateUrl(
          'https://xcloak.corp.local:8443/downloads/xcloak.apk',
          enrolledServerUrl: 'https://xcloak.corp.local:8443',
        ),
        'https://xcloak.corp.local:8443/downloads/xcloak.apk',
      );
      expect(
        validateApkUpdateUrl(
          'https://github.com/org/xcloak/releases/download/v1.0.0/app.apk',
          enrolledServerUrl: 'https://xcloak.corp.local',
        ),
        'https://github.com/org/xcloak/releases/download/v1.0.0/app.apk',
      );
      expect(
        validateApkUpdateUrl(
          'https://objects.githubusercontent.com/releases/app.apk',
          enrolledServerUrl: 'https://xcloak.corp.local',
        ),
        'https://objects.githubusercontent.com/releases/app.apk',
      );
    });

    test('rejects http, untrusted host, different port, or credentials', () {
      expect(
        () => validateApkUpdateUrl(
          'http://xcloak.corp.local/app.apk',
          enrolledServerUrl: 'https://xcloak.corp.local',
        ),
        throwsArgumentError,
      );
      expect(
        () => validateApkUpdateUrl(
          'https://evil.attacker.tld/app.apk',
          enrolledServerUrl: 'https://xcloak.corp.local',
        ),
        throwsArgumentError,
      );
      expect(
        () => validateApkUpdateUrl(
          'https://xcloak.corp.local:9999/app.apk',
          enrolledServerUrl: 'https://xcloak.corp.local:8443',
        ),
        throwsArgumentError,
      );
      expect(
        () => validateApkUpdateUrl(
          'https://user:pass@github.com/app.apk',
          enrolledServerUrl: 'https://xcloak.corp.local',
        ),
        throwsArgumentError,
      );
    });
  });
}
