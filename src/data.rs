#![allow(dead_code, non_upper_case_globals)]
// Bytes assembled from src/data/{shellcode,big_table,patches_data}.asm by build.rs.


pub const SHELLCODE_DATA: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/shellcode.bin"));
pub const PATCHES_DATA: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/patches_data.bin"));
pub const BIG_TABLE: &[u8] =
    include_bytes!(concat!(env!("OUT_DIR"), "/big_table.bin"));

// Shellcode offsets
pub const L_0040B000_OFF: usize = 0;
pub const L_0040B290_OFF: usize = 656;
pub const L_0040C1A0_OFF: usize = 4512;
pub const L_0040C450_OFF: usize = 5200;
pub const L_0040C706_OFF: usize = 5894;
pub const L_0040C70A_OFF: usize = 5898;
pub const L_0040D128_OFF: usize = 8487;
pub const L_0040D228_OFF: usize = 8743;
pub const L_0040D229_OFF: usize = 8744;
pub const L_0040D390_OFF: usize = 9103;
pub const L_0040D790_OFF: usize = 10127;
pub const L_0040DDDE_OFF: usize = 11741;

// Patches data offsets
pub const L_0040F3CC_OFF: usize = 0;
pub const L_0040F3CF_OFF: usize = 3;
pub const L_0040F3D1_OFF: usize = 5;
pub const PATCH_EXITPROC_ADDR_OFF: usize = 6;
pub const L_0040F3D7_OFF: usize = 11;
pub const L_0040F3D8_OFF: usize = 12;
pub const L_0040F3DD_OFF: usize = 17;
pub const L_0040F3E2_OFF: usize = 22;
pub const L_0040F3E3_OFF: usize = 23;
pub const L_0040F3E8_OFF: usize = 28;
pub const L_0040F3EE_OFF: usize = 34;
pub const L_0040F3F0_OFF: usize = 36;
pub const L_0040F3F4_OFF: usize = 40;
pub const L_0040F3FC_OFF: usize = 48;
pub const L_0040F3FE_OFF: usize = 50;
pub const L_0040F400_OFF: usize = 52;
pub const L_0040F402_OFF: usize = 54;
pub const L_0040F404_OFF: usize = 56;
pub const L_0040F406_OFF: usize = 58;
pub const L_0040F408_OFF: usize = 60;
pub const L_0040F40A_OFF: usize = 62;
pub const L_0040F40E_OFF: usize = 66;
pub const L_0040F410_OFF: usize = 68;
pub const L_0040F411_OFF: usize = 69;
pub const L_0040F41C_OFF: usize = 80;
pub const L_0040F41D_OFF: usize = 81;
pub const L_0040F42C_OFF: usize = 96;
pub const L_0040F42E_OFF: usize = 98;
pub const L_0040F438_OFF: usize = 108;
pub const L_0040F43D_OFF: usize = 113;
pub const L_0040F445_OFF: usize = 121;
pub const L_0040F453_OFF: usize = 135;
pub const L_0040F455_OFF: usize = 137;
pub const L_0040F466_OFF: usize = 154;
pub const L_0040F467_OFF: usize = 155;
pub const L_0040F475_OFF: usize = 169;
pub const L_0040F477_OFF: usize = 171;
pub const L_0040F4C7_OFF: usize = 251;
pub const L_0040F4C9_OFF: usize = 253;
pub const L_0040F519_OFF: usize = 333;
pub const L_0040F51B_OFF: usize = 335;
pub const L_0040F56B_OFF: usize = 415;
pub const L_0040F56F_OFF: usize = 419;
