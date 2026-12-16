package com.xcloak.posture;

import android.app.KeyguardManager;
import android.app.admin.DevicePolicyManager;
import android.content.Context;
import android.content.Intent;
import android.content.IntentFilter;
import android.content.pm.PackageManager;
import android.os.BatteryManager;
import android.os.Build;
import android.provider.Settings;
import io.flutter.embedding.engine.plugins.FlutterPlugin;
import io.flutter.plugin.common.MethodChannel;
import io.flutter.plugin.common.StandardMethodCodec;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;

public final class AndroidPosturePlugin implements FlutterPlugin {
    private MethodChannel channel;
    private MethodChannel installerChannel;

    @Override
    public void onAttachedToEngine(FlutterPluginBinding binding) {
        Context context = binding.getApplicationContext();
        channel = new MethodChannel(binding.getBinaryMessenger(), "xcloak.agent/posture");
        channel.setMethodCallHandler((call, result) -> {
            if ("read".equals(call.method)) {
                result.success(read(context));
            } else if ("deviceIdentity".equals(call.method)) {
                result.success(deviceIdentity(context));
            } else {
                result.notImplemented();
            }
        });
        installerChannel = new MethodChannel(
            binding.getBinaryMessenger(),
            "xcloak.agent/app_installers",
            StandardMethodCodec.INSTANCE,
            binding.getBinaryMessenger().makeBackgroundTaskQueue());
        installerChannel.setMethodCallHandler((call, result) -> {
            if ("read".equals(call.method)) {
                result.success(readAppInstallers(context.getPackageManager(), call.arguments));
            } else {
                result.notImplemented();
            }
        });
    }

    @Override
    public void onDetachedFromEngine(FlutterPluginBinding binding) {
        channel.setMethodCallHandler(null);
        installerChannel.setMethodCallHandler(null);
    }

    @SuppressWarnings("deprecation")
    private Map<String, String> readAppInstallers(PackageManager packageManager, Object arguments) {
        Map<String, String> installers = new HashMap<>();
        if (!(arguments instanceof List<?>)) {
            return installers;
        }
        for (Object entry : (List<?>) arguments) {
            if (!(entry instanceof String)) {
                continue;
            }
            String packageName = (String) entry;
            try {
                String installer;
                if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) {
                    installer = packageManager.getInstallSourceInfo(packageName).getInstallingPackageName();
                } else {
                    installer = packageManager.getInstallerPackageName(packageName);
                }
                if (installer != null && !installer.isEmpty()) {
                    installers.put(packageName, installer);
                }
            } catch (PackageManager.NameNotFoundException | RuntimeException ignored) {
                // Package visibility and installs can change between inventory and attribution.
            }
        }
        return installers;
    }

    private String deviceIdentity(Context context) {
        try {
            String id = Settings.Secure.getString(context.getContentResolver(), Settings.Secure.ANDROID_ID);
            if (id == null || !id.matches("[0-9a-fA-F]{1,16}") || id.matches("0+")) {
                return null;
            }
            String normalized = id.toLowerCase(Locale.ROOT).replaceFirst("^0+", "");
            byte[] digest = MessageDigest.getInstance("SHA-256").digest(
                ("com.xcloak.agent/android-identity/v1/" + normalized).getBytes(StandardCharsets.UTF_8));
            StringBuilder output = new StringBuilder("android-v1:");
            for (byte value : digest) {
                output.append(Character.forDigit((value & 0xff) >>> 4, 16));
                output.append(Character.forDigit(value & 0x0f, 16));
            }
            return output.toString();
        } catch (RuntimeException | NoSuchAlgorithmException ignored) {
            return null;
        }
    }

    private Map<String, Object> read(Context context) {
        Map<String, Object> posture = new HashMap<>();
        posture.put("developer_mode_on", readGlobal(context, Settings.Global.DEVELOPMENT_SETTINGS_ENABLED));
        posture.put("usb_debugging_enabled", readGlobal(context, Settings.Global.ADB_ENABLED));
        posture.put("unknown_sources_enabled", readUnknownSources(context));
        posture.put("is_encrypted", readEncryption(context));
        posture.put("has_passcode", readDeviceSecure(context));
        try {
            Intent battery = context.registerReceiver(null, new IntentFilter(Intent.ACTION_BATTERY_CHANGED));
            if (battery != null) {
                int level = battery.getIntExtra(BatteryManager.EXTRA_LEVEL, -1);
                int scale = battery.getIntExtra(BatteryManager.EXTRA_SCALE, -1);
                if (level >= 0 && scale > 0) {
                    posture.put("battery_level", level * 100 / scale);
                }
                int status = battery.getIntExtra(BatteryManager.EXTRA_STATUS, BatteryManager.BATTERY_STATUS_UNKNOWN);
                if (status != BatteryManager.BATTERY_STATUS_UNKNOWN) {
                    posture.put("battery_charging", status == BatteryManager.BATTERY_STATUS_CHARGING
                        || status == BatteryManager.BATTERY_STATUS_FULL);
                }
            }
        } catch (RuntimeException ignored) {
            // The other observations remain valid if battery information is unavailable.
        }
        return posture;
    }

    private Boolean readGlobal(Context context, String setting) {
        try {
            return Settings.Global.getInt(context.getContentResolver(), setting) != 0;
        } catch (Settings.SettingNotFoundException | RuntimeException ignored) {
            return null;
        }
    }

    @SuppressWarnings("deprecation")
    private Boolean readUnknownSources(Context context) {
        try {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O) {
                return context.getPackageManager().canRequestPackageInstalls();
            }
            return Settings.Secure.getInt(context.getContentResolver(),
                Settings.Secure.INSTALL_NON_MARKET_APPS) != 0;
        } catch (Settings.SettingNotFoundException | RuntimeException ignored) {
            return null;
        }
    }

    private Boolean readDeviceSecure(Context context) {
        try {
            KeyguardManager keyguard = context.getSystemService(KeyguardManager.class);
            return keyguard == null ? null : keyguard.isDeviceSecure();
        } catch (RuntimeException ignored) {
            return null;
        }
    }

    @SuppressWarnings("deprecation")
    private Boolean readEncryption(Context context) {
        try {
            DevicePolicyManager policy = context.getSystemService(DevicePolicyManager.class);
            if (policy == null) {
                return null;
            }
            switch (policy.getStorageEncryptionStatus()) {
                case DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE:
                case DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_DEFAULT_KEY:
                case DevicePolicyManager.ENCRYPTION_STATUS_ACTIVE_PER_USER:
                    return true;
                case DevicePolicyManager.ENCRYPTION_STATUS_INACTIVE:
                case DevicePolicyManager.ENCRYPTION_STATUS_UNSUPPORTED:
                    return false;
                default:
                    return null;
            }
        } catch (RuntimeException ignored) {
            return null;
        }
    }
}
