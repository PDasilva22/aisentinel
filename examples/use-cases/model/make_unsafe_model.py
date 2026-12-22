"""Write unsafe-model.pkl, a file that would run a command when it is loaded.

The command only prints a line. Scan the file, do not load it.
"""

import os
import pickle


class Payload:
    def __reduce__(self):
        return os.system, ("echo this could have been any command",)


with open("unsafe-model.pkl", "wb") as file:
    pickle.dump(Payload(), file)
