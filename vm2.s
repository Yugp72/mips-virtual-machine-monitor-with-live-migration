LI $t2, 5
SNAPSHOT /mnt/data/snap_vm2_a.bin
ADDI $t2, $t2, 7
ORI $t3, $t2, 0x1
SNAPSHOT /mnt/data/snap_vm2_b.bin
ADDI $t2, $t2, 50
DUMP_PROCESSOR_STATE
