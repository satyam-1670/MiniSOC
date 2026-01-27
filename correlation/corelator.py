from collections import defaultdict
from datetime import timedelta

class corelator:
    def __init__(self):
        self.window=timedelta(minutes=15)
        self.buffer=defaultdict(list)

    def process(self,signal):
        '''signal format
        {entity,user/users,severity,reason}'''

        entities =[]
        if 'user' in signal:
            entities.append(signal['user'])
        if 'users' in signal:
            entities.extend(signal['users'])
        
        incidents=[]
        for entity in entities:
            self.buffer[entity].append(signal)
            recent = self.buffer[entity][-5:]
            if len(recent)>=2:                  # 1 high ignore 1 medium ignore 2 medium catch
                incidents.append({
                    "entity":entity,          
                    "signal":signal,
                    "severity":self.calculateseverity(recent)
                })
        return incidents
    def calculateseverity(self,signals):
        high = sum(1 for s in signals if s["severity"]=="high")

        if high>=2:
            return "high"
        return "medium"
        