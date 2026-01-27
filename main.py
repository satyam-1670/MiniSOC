from collectors.normalizer import collect_event
from detectors.brute_force import BruteforceDetector
from detectors.password_spraying import passwordsprayingDetector
from detectors.fim import FIMDetector
from correlation.corelator import corelator

detectors = [
    BruteforceDetector(),
    passwordsprayingDetector(),
    FIMDetector()
]

events = collect_event()
corlator=corelator()


signals = []
for event in events:
    print(event)
print("\n \t\t\tthis is a barrier for differentiate.")
for event in events:
    for detector in detectors:
        signal = detector.process(event)
        if signal:
            incidents=corlator.process(signal)
            for incident in incidents:
                print("incidents:",incident)
            


