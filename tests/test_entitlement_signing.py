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


if __name__ == "__main__":
    unittest.main()
