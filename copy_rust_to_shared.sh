modprobe nbd max_part=8 && \
qemu-nbd -c /dev/nbd0 shared.qcow2 && \
partprobe /dev/nbd0 && \
mount /dev/nbd0p1 /mnt && \
cp -v target/i686-pc-windows-msvc/debug/safedisc2cleaner.exe /mnt/safedisc2cleaner-rust.exe && \
cp -v build/rebuilt.exe /mnt/safedisc2cleaner-asm.exe && \
cp -v Black_White_Patch_v1.100.exe /mnt && \
cp -v black_white_patch_v1_20.exe /mnt && \
cp -v orig/Safedisc2Cleaner.exe /mnt/safedisc2cleaner-orig.exe && \
cp -v /mnt/safedisc2cleaner-rust.log /mnt/safedisc2cleaner-asm.log '/mnt/Black & White/'SD2cleaned*.exe '/mnt/Black & White/'*.bin .
umount /mnt
qemu-nbd -d /dev/nbd0
