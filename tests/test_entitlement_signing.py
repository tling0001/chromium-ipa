import base64
import plistlib
import tempfile
import unittest
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "scripts"))
import apple_sign_ipa as signer


class CustomBundleIdTests(unittest.TestCase):
    def make_bundle(self, root, name, identifier):
        bundle = root / name
        bundle.mkdir()
        (bundle / "Info.plist").write_bytes(
            plistlib.dumps({"CFBundleIdentifier": identifier})
        )
        return bundle

    def test_rewrites_main_and_embedded_bundle_ids(self):
        with tempfile.TemporaryDirectory() as tmp:
            base = Path(tmp)
            app = self.make_bundle(base, "Chromium.app", "org.chromium.chrome.ios.dev")
            share = self.make_bundle(app, "ShareExtension.appex",
                                     "org.chromium.chrome.ios.dev.ShareExtension")
            widget = self.make_bundle(app, "WidgetKitExtension.appex",
                                      "org.chromium.chrome.ios.dev.WidgetKitExtension")
            result = signer.rewrite_bundle_ids(
                app, [share, widget, app], "com.example.browser"
            )
            self.assertEqual(result["org.chromium.chrome.ios.dev"], "com.example.browser")
            self.assertEqual(
                signer.bid(share), "com.example.browser.ShareExtension"
            )
            self.assertEqual(
                signer.bid(widget), "com.example.browser.WidgetKitExtension"
            )

    def test_rejects_invalid_custom_bundle_id(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self.make_bundle(Path(tmp), "Chromium.app",
                                   "org.chromium.chrome.ios.dev")
            with self.assertRaisesRegex(RuntimeError, "valid reverse-DNS"):
                signer.rewrite_bundle_ids(app, [app], "not a bundle id")

    def test_rejects_embedded_bundle_outside_main_namespace(self):
        with tempfile.TemporaryDirectory() as tmp:
            app = self.make_bundle(Path(tmp), "Chromium.app",
                                   "org.chromium.chrome.ios.dev")
            extension = self.make_bundle(app, "Unrelated.appex",
                                         "com.other.extension")
            with self.assertRaisesRegex(RuntimeError, "not under the main app ID"):
                signer.rewrite_bundle_ids(
                    app, [extension, app], "com.example.browser"
                )

    def test_app_store_profile_omits_registered_devices(self):
        class FakeApple(signer.Apple):
            def __init__(self):
                self.request = None

            def pages(self, path):
                self.profile_query = path
                return []

            def req(self, method, path, **kwargs):
                self.request = (method, path, kwargs)
                return {"data": {"attributes": {"profileContent": base64.b64encode(b"profile").decode()}}}

        with tempfile.TemporaryDirectory() as tmp:
            apple = FakeApple()
            profile_path = Path(tmp) / "app-store.mobileprovision"
            apple.profile("Chromium App Store com.example.browser",
                          "app-id", "cert-id", [], profile_path, "IOS_APP_STORE")

            method, path, kwargs = apple.request
            self.assertEqual(apple.profile_query, "/profiles?filter[profileType]=IOS_APP_STORE&limit=200")
            self.assertEqual((method, path), ("POST", "/profiles"))
            relationships = kwargs["json"]["data"]["relationships"]
            self.assertNotIn("devices", relationships)
            self.assertEqual(
                kwargs["json"]["data"]["attributes"]["profileType"], "IOS_APP_STORE"
            )
            self.assertEqual(profile_path.read_bytes(), b"profile")

    def test_adhoc_profile_includes_registered_devices(self):
        class FakeApple(signer.Apple):
            def __init__(self):
                self.request = None

            def pages(self, path):
                return []

            def req(self, method, path, **kwargs):
                self.request = kwargs["json"]
                return {"data": {"attributes": {"profileContent": base64.b64encode(b"profile").decode()}}}

        with tempfile.TemporaryDirectory() as tmp:
            apple = FakeApple()
            apple.profile("Chromium Ad Hoc com.example.browser",
                          "app-id", "cert-id", ["device-id"],
                          Path(tmp) / "adhoc.mobileprovision", "IOS_APP_ADHOC")

            relationships = apple.request["data"]["relationships"]
            self.assertEqual(
                relationships["devices"]["data"],
                [{"type": "devices", "id": "device-id"}],
            )


if __name__ == "__main__":
    unittest.main()
