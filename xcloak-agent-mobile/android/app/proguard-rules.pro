# Flutter wrapper and engine bindings
-keep class io.flutter.app.** { *; }
-keep class io.flutter.plugin.** { *; }
-keep class io.flutter.util.** { *; }
-keep class io.flutter.view.** { *; }
-keep class io.flutter.** { *; }
-keep class io.flutter.plugins.** { *; }
-keep class com.xcloak.agent.** { *; }

# Keep flutter_background_service & AndroidX components
-keep class id.flutter.flutter_background_service.** { *; }
-dontwarn io.flutter.embedding.**
