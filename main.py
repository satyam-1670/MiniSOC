from collectors.normalizer import collect_event
from detectors.brute_force import BruteforceDetector
from detectors.password_spraying import passwordsprayingDetector
from detectors.fim import FIMDetector

detectors = [
    BruteforceDetector(),
    passwordsprayingDetector(),
    FIMDetector()
]

events = collect_event()

signals = []

for event in events:
    for detector in detectors:
        signal = detector.process(event)
        if signal:
            signals.append(signal)

for s in signals:
    print("⚠️ DETECTION:", s)
