from detectors.base import Detector
from collections import defaultdict
from datetime import timedelta

class BruteforceDetector(Detector):
    def __init__(self):
        super().__init__("brute force")
        self.failed_attempts = defaultdict(list)
        self.thresold=5
        self.window=timedelta(minutes=5)
    def process(self,event):
        if event["event_type"]!="auth_fail":
            return None
        
        user=event["user"]
        time=event["timestamp"]
        self.failed_attempts[user].append(time)

        self.failed_attempts[user]=[
            t for t in self.failed_attempts[user]
            if time -t<=self.window
        ]

        if len(self.failed_attempts[user])>=self.thresold:
            return{
                "detector":self.name,
                "user":user,
                "severity":"high",
                "reason":"multiple failed logins on same user "
            }