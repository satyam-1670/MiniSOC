from detectors.base import Detector

class FIMDetector(Detector):
    def __init__(self):
        super().__init__("File Integrity")

    def process(self, event):
        if event["event_type"] != "file_change":
            return None

        return {
            "detector": self.name,
            "user": event["user"],
            "file": event["resource"],
            "severity": "high",
            "reason": "Critical file modified"
        }
