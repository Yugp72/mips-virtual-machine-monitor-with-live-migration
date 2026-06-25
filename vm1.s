LI $t0, 1
SNAPSHOT snap_vm1_a.bin
ADDI $t0, $t0, 10
ORI $t1, $t0, 0x3
SNAPSHOT snap_vm1_b.bin
ADDI $t0, $t0, 100
DUMP_PROCESSOR_STATE
