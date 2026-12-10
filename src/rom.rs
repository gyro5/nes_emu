#[derive(Debug, PartialEq)]
pub enum Mirroring {
    Vertical,
    Horizontal,
    FourScreen,
}

pub struct Rom {
    pub prg_rom: Vec<u8>,            // Program ROM for CPU
    pub chr_rom: Vec<u8>,            // Graphic ROM for PPU
    pub mapper: u16,                  // iNES mapper mode (only mapper 0 supported)
    pub screen_mirroring: Mirroring, // Mirroring mode
}

const NES_TAG: [u8; 4] = [0x4E, 0x45, 0x53, 0x1A];
const PRG_PAGE_SIZE: usize = 0x4000; // 16KiB
const CHR_PAGE_SIZE: usize = 0x2000; // 8KiB

impl Rom {
    pub fn new(raw: &[u8]) -> Result<Rom, String> {
        // Check length and first 4 bytes of header
        if raw.len() < 16 || raw[0..4] != NES_TAG {
            return Err("File is not in iNES format".to_string());
        }

        // Get iNES format version
        if raw[7] & 0x0C == 0x08 {
            Rom::new_nes_2_0(raw)
        } else {
            Rom::new_ines_1(raw)
        }
    }

    /// https://www.nesdev.org/wiki/INES
    ///
    /// ### iNES 1.0 ROM format:
    /// - 16-byte header
    /// - Optional 512-byte trainer region (ignored)
    /// - PRG ROM
    /// - CHR ROM
    ///
    /// Header format: 16 bytes
    /// - Bytes 0-3: should be [4E 45 53 1A] ("NES\x1A")
    /// - Byte 4: size of PRG ROM (in 16KiB)
    /// - Byte 5: size of CHR ROM (in 8KiB)
    /// - Bytes 6, 7: control bytes
    /// - Byte 8: size of PRG-RAM in 8 KiB (rarely used)
    /// - Byte 9-15: must be all 0x00 (rarely used and unused)
    ///
    /// Control byte 6: [7][6][5][4][3][2][1][0]
    /// - [7-4]: 4 lower bits of mapper type
    /// - [3]: 1 if four-screen VRAM layout
    /// - [2]: 1 if has trainer region
    /// - [1]: 1 if has battery-backed RAM (for game save)
    /// - [0]: Mirroring, 0 for horizontal, 1 for vertical
    ///
    /// Control byte 7: [7][6][5][4][3][2][1][0]
    /// - [7-4]: 4 upper bits of mapper type
    /// - [3-2]: 00 if iNES 1.0, 10 if iNES 2.0
    /// - [1-0]: Should be 00 for iNES 1.0
    fn new_ines_1(raw: &[u8]) -> Result<Rom, String> {
        // Check mapper type (see note above about 4 upper bits and 4 lower bits)
        // Only mapper 0 is supported currently.
        // See: https://www.nesdev.org/wiki/Mapper
        let mapper = (raw[7] & 0b1111_0000) | (raw[6] >> 4);
        if mapper != 0 {
            return Err(format!("Mapper {mapper} not supported."));
        }

        // Get mirroring mode
        let four_screen = (raw[6] & 0b1000) != 0;
        let vertical = (raw[6] & 0b1) != 0;
        let screen_mirroring = match (four_screen, vertical) {
            (true, _) => Mirroring::FourScreen,
            (false, true) => Mirroring::Vertical,
            (false, false) => Mirroring::Horizontal,
        };

        // Get PRG and CHR part sizes
        let prg_size = raw[4] as usize * PRG_PAGE_SIZE;
        let chr_size = raw[5] as usize * CHR_PAGE_SIZE;

        // Check if there is a trainer region that should be skipped
        let trainer_to_skip = (raw[6] & 0b100) != 0;

        // Calculate starting position of PRG and CHR regions
        let prg_start = 16 + if trainer_to_skip { 512 } else { 0 };
        let chr_start = prg_start + prg_size; // CHR right after PRG

        Ok(Rom {
            prg_rom: raw[prg_start..(prg_start + prg_size)].to_vec(),
            chr_rom: raw[chr_start..(chr_start + chr_size)].to_vec(),
            mapper: mapper as u16,
            screen_mirroring,
        })
    }

    /// Very basic support for NES 2.0 format, mappers other than 0 are still not supported.
    /// See: https://www.nesdev.org/wiki/NES_2.0
    ///
    /// ### NES 2.0 file format
    /// - 16-byte header
    /// - Trainer (0 or 512 bytes)
    /// - PRG ROM
    /// - CHR ROM
    /// - Misc ROM (not supported here currently)
    ///
    /// ### NES 2.0 Header format
    /// - Bytes 0-3: Same as iNES 1.0
    /// - Byte 4: LSB of PRG ROM size
    /// - Byte 5: LSB of CHR ROM size
    /// - Bytes 6-8: Control bytes (mapper, mirroring, trainer)
    /// - Byte 9: CHR/PRG ROM MSB (in that order)
    /// - Byte 10-15: Other information, not supported here
    fn new_nes_2_0(raw: &[u8]) -> Result<Rom, String> {
        // Only mapper 0 is supported currently.
        // See: https://www.nesdev.org/wiki/Mapper (look for all mapper bits in bytes 6-8)
        let mapper = (raw[6] >> 4) as u16 | (raw[7] & 0xF0) as u16 | (raw[8] as u16 & 0xF << 8);
        let submapper = raw[8] & 0xF0;
        if mapper != 0 || submapper != 0 {
            return Err(format!("Mapper {mapper} and submapper {submapper} not supported."));
        }

        // Get mirroring mode and alternative nametables config (same as iNES 1.0)
        let four_screen = (raw[6] & 0b1000) != 0;
        let vertical = (raw[6] & 0b1) != 0;
        let screen_mirroring = match (four_screen, vertical) {
            (true, _) => Mirroring::FourScreen,
            (false, true) => Mirroring::Vertical,
            (false, false) => Mirroring::Horizontal,
        };

        // Get PRG and CHR part sizes
        let prg_size = Rom::calculate_nes_2_0_rom_size(raw[4], raw[9] & 0xF, PRG_PAGE_SIZE);
        let chr_size = Rom::calculate_nes_2_0_rom_size(raw[5], raw[9] >> 4, CHR_PAGE_SIZE);

        // Check if there is a trainer region that should be skipped
        let trainer_to_skip = (raw[6] & 0b100) != 0;

        // Calculate starting position of PRG and CHR regions
        let prg_start = 16 + if trainer_to_skip { 512 } else { 0 };
        let chr_start = prg_start + prg_size; // CHR right after PRG

        Ok(Rom {
            prg_rom: raw[prg_start..(prg_start + prg_size)].to_vec(),
            chr_rom: raw[chr_start..(chr_start + chr_size)].to_vec(),
            mapper,
            screen_mirroring,
        })
    }

    /// Calculate the size of PRG or CHR ROM for NES 2.0 format.
    /// See: https://www.nesdev.org/wiki/NES_2.0#PRG-ROM_Area
    fn calculate_nes_2_0_rom_size(lsb: u8, msb: u8, page_size: usize) -> usize {
        // MSB should only have 4 bits aka a nybble
        assert!(msb <= 0xF);

        if msb == 0xF {
            // Exponent-multiplier notation when MSB is 0xF
            let multiplier = lsb & 0b11;
            let exponent = lsb & 0b1111_1100 >> 2;
            2_usize.pow(exponent as u32) * (multiplier as usize * 2 + 1)
        } else {
            ((msb as usize) << 8 | lsb as usize) * page_size
        }
    }

    pub fn read_prg_byte(&self, mut addr: u16) -> u8 {
        // Mirroring if needed
        if self.prg_rom.len() == 0x4000 {
            addr %= 0x4000;
        }
        self.prg_rom[addr as usize]
    }
}

#[cfg(test)]
pub mod test {
    use super::*;

    pub fn create_test_rom(mut prg: Vec<u8>) -> Rom {
        let header = vec![
            0x4E,        // |
            0x45,        // |
            0x53,        // |
            0x1A,        // +-> 4 header bytes
            0x01,        // 1 page PRG
            0x01,        // 1 page CHR
            0b0000_0001, // 1 in last bit for vertical mirroring
            0b1111_0000, // "0000" for iNES 1.0
        ];
        let header_res = vec![0; 16 - header.len()];
        prg.resize(PRG_PAGE_SIZE, 0);
        let raw_chr = vec![0; CHR_PAGE_SIZE];
        let raw = [header, header_res, prg, raw_chr].concat();
        assert_eq!(raw.len(), 16 + PRG_PAGE_SIZE + CHR_PAGE_SIZE);

        // Can panic because this is for testing
        Rom::new(&raw).unwrap()
    }

    pub fn dummy_rom() -> Rom {
        create_test_rom(vec![0; PRG_PAGE_SIZE])
    }

    #[test]
    fn test_file_not_ines() {
        // Last byte is different from expected
        let result = Rom::new(&[0x4E, 0x45, 0x53, 0x1B]);
        assert!(result.is_err_and(|msg| { msg == "File is not in iNES format" }));
    }

    #[test]
    fn test_good_ines_file() {
        let rom = dummy_rom();
        assert!(
            rom.prg_rom.len() == PRG_PAGE_SIZE
                && rom.chr_rom.len() == CHR_PAGE_SIZE
                && rom.mapper == 0b1111_0000
                && rom.screen_mirroring == Mirroring::Vertical
        )
    }
}
