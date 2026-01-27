class Detector:
    def __init__(self,name):
        self.name=name

    def process(self,event):

        raise NotImplementedError