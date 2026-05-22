#Attempts to extract strings from a rust binary
#@author tautology
#@category Strings
#@runtime Jython

from ghidra.program.model.data import StringDataType
from ghidra.program.model.util import CodeUnitInsertionException

def find_pointers():
    memory = currentProgram.getMemory()
    pointers = memory.getBlock(".data.rel.ro")
    blob = memory.getBlock(".rodata")
    current = pointers.getStart()
    end = pointers.getEnd()

    while current <= end:
        print("Current: {}".format(current))
        # possible address
        address = toAddr(memory.getLong(current).getLength())
        current=current.add(4)
        if not blob.contains(address):
           continue

        length = memory.getLong(current)    
        # Do some sanity checks
        current=current.add(4)
        if length < 4 or length > 200:
           continue

        print("Adding string at {}, length {}".format(address, length))
        listing = currentProgram.getListing()
        listing.clearCodeUnits(address, address.add(4), False)
        
        # Apply the String data type
        listing.createData(address, StringDataType.dataType, length)

# Execution entry point
if __name__ == "__main__":
    find_pointers()
