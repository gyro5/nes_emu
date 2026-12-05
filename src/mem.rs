// Ref: https://www.nesdev.org/obelisk-6502-guide/addressing.html
#[derive(Debug)]
pub enum AddressingMode {
    Immediate,      // Address is the pc (operand is next byte)
    ZeroPage,       // Address in the first mem page (first 256 bytes)
    ZeroPageX,      // ZeroPage + Offset in reg X
    ZeroPageY,      // ZeroPage + Offset in reg Y
    Absolute,       // Use next 2 bytes as address
    AbsoluteX,      // Absolute + Offset in reg X
    AbsoluteY,      // Absolute + Offset in reg Y
    IndirectX,      // Next byte + X as pointer to the address
    IndirectY,      // Next byte as pointer to the address, then + offset Y
    Relative,       // Relative address (offset to current address)
    NoneAddressing, // No address
}

pub trait Mem {
    /// Return a byte at addr from the memory
    fn mem_read(&mut self, addr: u16) -> u8;

    /// Write a byte to the address addr in the memory
    fn mem_write(&mut self, addr: u16, data: u8);

    /// Read 2 bytes from the memory
    fn mem_read_u16(&mut self, addr: u16) -> u16 {
        // Address is in little-endian
        let lo = self.mem_read(addr) as u16;
        let hi = self.mem_read(addr.wrapping_add(1)) as u16;
        (hi << 8) | lo
    }

    /// Write 2 bytes to the memory
    fn mem_write_u16(&mut self, addr: u16, data: u16) {
        let hi = (data >> 8) as u8;
        let lo = (data & 0xff) as u8;
        self.mem_write(addr, lo);
        self.mem_write(addr.wrapping_add(1), hi);
    }

    /// Return true if reading 2 bytes from the passed address
    /// will cross from page 0 to page 1
    fn is_page_crossed(&self, addr: u16) -> bool {
        let lo_page = addr & 0xFF00;
        let hi_page = addr.wrapping_add(1) & 0xFF00;
        lo_page != hi_page
    }
}
