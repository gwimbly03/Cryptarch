"""Run with python3 tests/chrome_store.py. No network or credentials required."""
import io
import json
from pathlib import Path
import sys
import unittest
from unittest.mock import patch
import zipfile

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
import chrome


class StoreTest(unittest.TestCase):
    def test_store_package(self):
        source = io.BytesIO()
        folder = ROOT / "extension"
        with zipfile.ZipFile(source, "w") as bundle:
            for path in folder.rglob("*"):
                if path.is_file():
                    bundle.write(path, path.relative_to(folder))
        expected = json.loads((folder / "manifest.json").read_text())
        expected.pop("key")
        data = chrome.package(source, expected["version"])
        with zipfile.ZipFile(io.BytesIO(data)) as result:
            self.assertEqual(json.loads(result.read("manifest.json")), expected)
            self.assertEqual(result.read("content.js"), (folder / "content.js").read_bytes())
        with self.assertRaises(ValueError):
            chrome.package(source, "0.0.0")

    @patch.dict("os.environ", CWS_PUBLISHER_ID="fixture", CWS_TOKEN="fixture")
    @patch("chrome.time.sleep")
    @patch("chrome.urllib.request.urlopen")
    def test_async_upload(self, send, sleep):
        send.return_value.__enter__.return_value.read.side_effect = [
            b'{"uploadState":"IN_PROGRESS"}', b'{"lastAsyncUploadState":"SUCCEEDED"}',
            b'{"state":"PENDING_REVIEW"}',
        ]
        self.assertEqual(chrome.submit(b"package"), "PENDING_REVIEW")
        requests = [call.args[0] for call in send.call_args_list]
        self.assertEqual([r.get_method() for r in requests], ["POST", "GET", "POST"])
        self.assertEqual([r.full_url.split(":")[-1] for r in requests],
                         ["upload", "fetchStatus", "publish"])
        self.assertIn("/upload/v2/publishers/fixture/items/", requests[0].full_url)
        self.assertEqual(requests[0].data, b"package")

    def test_failed_upload_never_submits(self):
        with patch("chrome.request", return_value={"uploadState": "FAILED"}) as request:
            with self.assertRaises(SystemExit):
                chrome.submit(b"package")
            request.assert_called_once_with("upload", b"package")


if __name__ == "__main__":
    unittest.main()
