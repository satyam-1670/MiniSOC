from detectors.base import Detector
from collections import defaultdict
from datetime import timedelta

class passwordsprayingDetector(Detector):
    def __init__(self):
        super().__init__("password Spraying.")
        self.attempts=defaultdict(list)
        self.window=timedelta(minutes=5)
        self.user_thresold=5

    def process(self,event):
        if event["event_type"] != "auth fail":
            return None
        
        key=event["resource"]
        time=event["timestamp"]
        user=event["user"]

        self.attempts[key].append((time,user))
        self.attempts[key]=[(t,u) for (t,u) in self.attempts[key]
                            if time-t<=self.window
        ]

        users={u for (_,u) in self.attempts[key]}

        if len(users)>=self.user_thresold:
            return{
                "detector": self.name,
                "users":list(users),
                "severity":"high",
                "reason":"same service auth failure accross multiple users"
            }
