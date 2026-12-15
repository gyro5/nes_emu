use crate::apu::APU;
use crate::apu::pulse_wave_channel::PulseChannelByte;
use crate::apu::triangle_channel::TriangleChannelByte;
use crate::joypad::Joypad;
use crate::ppu::PPU;
use crate::{mem::Mem, ppu::NesPPU, rom::Rom};

//  _______________ $10000  _______________
// | PRG-ROM       |       |               |
// | Upper Bank    |       |               |
// |_ _ _ _ _ _ _ _| $C000 | PRG-ROM       |
// | PRG-ROM       |       |               |
// | Lower Bank    |       |               |
// |_______________| $8000 |_______________|
// | SRAM          |       | SRAM          |
// |_______________| $6000 |_______________|
// | Expansion ROM |       | Expansion ROM |
// |_______________| $4020 |_______________|
// | I/O Registers |       |               |
// |_ _ _ _ _ _ _ _| $4000 |               |
// | Mirrors       |       | I/O Registers |
// | $2000-$2007   |       |               |
// |_ _ _ _ _ _ _ _| $2008 |               |
// | I/O Registers |       |               |
// |_______________| $2000 |_______________|
// | Mirrors       |       |               |
// | $0000-$07FF   |       |               |
// |_ _ _ _ _ _ _ _| $0800 |               |
// | RAM           |       | RAM           |
// |_ _ _ _ _ _ _ _| $0200 |               |
// | Stack         |       |               |
// |_ _ _ _ _ _ _ _| $0100 |               |
// | Zero Page     |       |               |
// |_______________| $0000 |_______________|
pub struct Bus<'a> {
    cpu_vram: [u8; 2048], // 2 KiB of ram
    prg_rom: Vec<u8>,
    ppu: NesPPU,
    apu: APU,
    joypad1: Joypad,

    cycles: usize,
    gameloop_callback: Box<dyn FnMut(&NesPPU, &mut Joypad, &mut APU) + 'a>,
}

impl<'a> Bus<'a> {
    pub fn new<F>(rom: Rom, gameloop_callback: F) -> Self
    where
        F: FnMut(&NesPPU, &mut Joypad, &mut APU) + 'a,
    {
        let ppu = NesPPU::new(rom.chr_rom, rom.screen_mirroring);

        Bus {
            cpu_vram: [0; 2048],
            prg_rom: rom.prg_rom,
            ppu,
            apu: APU::new(),
            joypad1: Joypad::new(),
            cycles: 0,
            gameloop_callback: Box::from(gameloop_callback),
        }
    }

    pub fn read_prg_byte(&self, mut addr: u16) -> u8 {
        // Mirroring if needed
        if self.prg_rom.len() == 0x4000 {
            addr %= 0x4000;
        }
        self.prg_rom[addr as usize]
    }

    /// Keep track of the number of CPU cycles just passed and propagate
    /// the correct cycle count to other component like PPU.
    pub fn tick(&mut self, cycles: u8) {
        self.cycles += cycles as usize;

        // Tick the APU to make it generate samples into a buffer
        // The APU clocks at the same frequency as the CPU (almost, see the APU code)
        self.apu.tick(cycles);

        // Tick the PPU while checking for NMI interrupt
        // Call the gameloop callback if NMI was triggered (aka new frame)
        //
        // Note: ppu.tick actually returns whether there is a new frame, not
        // actually checking for NMI interrupt. So the previous way of checking
        // the return value of ppu.tick will not work.
        let nmi_before = self.ppu.nmi_interrupt.is_some();
        self.ppu.tick(cycles * 3);
        let nmi_after = self.ppu.nmi_interrupt.is_some();

        // The callback should be run right when there is a NMI interrupt, not when
        // ppu.tick return true, because ppu.tick will return true when a new frame
        // is being prepared, causing the scroll rendering to not work.
        if !nmi_before && nmi_after {
            (self.gameloop_callback)(&self.ppu, &mut self.joypad1, &mut self.apu);
        }
    }

    /// Poll the status of PPU NMI interrupt
    pub fn poll_nmi_status(&mut self) -> Option<u8> {
        // take() to take the value and leave None in PPU after
        self.ppu.nmi_interrupt.take()
    }
}

/*
About RAM mirroring:

- CPU's 2 KiB of memory is mirrored 3 times (4 copies in total), at addresses
[0x000..0x800], [0x800..0x1000], [0x1000..0x1800], [0x1800..0x2000] (ie. ignore
2 high bits of the 13-bit address, only use 11 bits).

- PPU memory is also mirrored at [0x2000..0x2008], ..., [0x2008..0x4000] (ie.
mirrored many times the 8 bytes).

This is because how the physical wiring works (ie. the chip only uses 11 pin
for memory address for example, so the 2 high bits are ignored).
*/

const RAM_START: u16 = 0x0000;
const RAM_MIRROR_END: u16 = 0x1FFF;
const _PPU_REGISTERS_START: u16 = 0x2000;
const PPU_REGISTERS_MIRROR_END: u16 = 0x3FFF;
pub const PRG_START: u16 = 0x8000;
const PRG_END: u16 = 0xFFFF;

impl<'a> Mem for Bus<'a> {
    fn mem_read(&mut self, addr: u16) -> u8 {
        match addr {
            RAM_START..=RAM_MIRROR_END => {
                // Only take 11 bits
                let mirror_down_addr = addr & 0b111_1111_1111;
                self.cpu_vram[mirror_down_addr as usize]
            }

            0x2000 | 0x2001 | 0x2003 | 0x2005 | 0x2006 | 0x4014 => {
                panic!("Attempt to read from write-only PPU address {:x}", addr);
            }

            0x2002 => self.ppu.read_status(),
            0x2004 => self.ppu.read_oam_data(),
            0x2007 => self.ppu.read_data(),

            0x2008..=PPU_REGISTERS_MIRROR_END => {
                let mirror_down_addr = addr & 0b00100000_00000111;
                self.mem_read(mirror_down_addr)
            }

            // APU pulse wave channel 1
            0x4000 => self.apu.read_pulse1(PulseChannelByte::PulseByte1),
            0x4001 => self.apu.read_pulse1(PulseChannelByte::PulseByte2),
            0x4002 => self.apu.read_pulse1(PulseChannelByte::PulseByte3),
            0x4003 => self.apu.read_pulse1(PulseChannelByte::PulseByte4),

            // APU pulse wave channel 2
            0x4004 => self.apu.read_pulse2(PulseChannelByte::PulseByte1),
            0x4005 => self.apu.read_pulse2(PulseChannelByte::PulseByte2),
            0x4006 => self.apu.read_pulse2(PulseChannelByte::PulseByte3),
            0x4007 => self.apu.read_pulse2(PulseChannelByte::PulseByte4),

            // APU triangle wave channel
            0x4008 => self.apu.read_triangle(TriangleChannelByte::TriangleByte1),
            // 0x4009 is unused
            0x400A => self.apu.read_triangle(TriangleChannelByte::TriangleByte2),
            0x400B => self.apu.read_triangle(TriangleChannelByte::TriangleByte3),

            0x4015 => self.apu.read_ctrl_reg(),

            0x4016 => self.joypad1.read(),

            // TODO add another joypad
            PRG_START..=PRG_END => self.read_prg_byte(addr - PRG_START),

            _ => {
                // panic!("Ignoring memory access at address {addr:#x}");
                0
            }
        }
    }

    fn mem_write(&mut self, addr: u16, data: u8) {
        match addr {
            RAM_START..=RAM_MIRROR_END => {
                // Only take 11 bits
                let mirror_down_addr = addr & 0b111_1111_1111;
                self.cpu_vram[mirror_down_addr as usize] = data;
            }

            0x2000 => {
                self.ppu.write_to_ctrl(data);
            }

            0x2001 => {
                self.ppu.write_to_mask(data);
            }

            0x2003 => {
                self.ppu.write_to_oam_addr(data);
            }

            0x2004 => {
                self.ppu.write_to_oam_data(data);
            }

            0x2005 => {
                self.ppu.write_to_scroll(data);
            }

            0x2006 => {
                self.ppu.write_to_ppu_addr(data);
            }

            0x2007 => {
                self.ppu.write_to_data(data);
            }

            // APU pulse wave channel 1
            0x4000 => self.apu.write_pulse1(PulseChannelByte::PulseByte1, data),
            0x4001 => self.apu.write_pulse1(PulseChannelByte::PulseByte2, data),
            0x4002 => self.apu.write_pulse1(PulseChannelByte::PulseByte3, data),
            0x4003 => self.apu.write_pulse1(PulseChannelByte::PulseByte4, data),

            // APU pulse wave channel 2
            0x4004 => self.apu.write_pulse2(PulseChannelByte::PulseByte1, data),
            0x4005 => self.apu.write_pulse2(PulseChannelByte::PulseByte2, data),
            0x4006 => self.apu.write_pulse2(PulseChannelByte::PulseByte3, data),
            0x4007 => self.apu.write_pulse2(PulseChannelByte::PulseByte4, data),

            // APU triangle wave channel
            0x4008 => self
                .apu
                .write_triangle(TriangleChannelByte::TriangleByte1, data),
            // 0x4009 is unused
            0x400A => self
                .apu
                .write_triangle(TriangleChannelByte::TriangleByte2, data),
            0x400B => self
                .apu
                .write_triangle(TriangleChannelByte::TriangleByte3, data),

            0x4015 => self.apu.write_ctrl_reg(data),

            // https://www.nesdev.org/wiki/PPU_programmer_reference#OAMDMA_-_Sprite_DMA_($4014_write)
            0x4014 => {
                let mut buffer = [0_u8; 256];

                // Copy from the CPU memory into a buffer
                let hi = (data as u16) << 8;
                for i in 0..256_u16 {
                    buffer[i as usize] = self.mem_read(hi + i);
                }

                // Copy from the buffer to PPU
                self.ppu.write_oam_dma(&buffer);

                // From the textbook:
                // todo: handle this eventually
                // let add_cycles: u16 = if self.cycles % 2 == 1 { 514 } else { 513 };
                // self.tick(add_cycles); //todo this will cause weird effects as PPU will have 513/514 * 3 ticks
            }

            0x4016 => {
                self.joypad1.write(data);
            }

            0x2008..=PPU_REGISTERS_MIRROR_END => {
                let mirror_down_addr = addr & 0b00100000_00000111;
                self.mem_write(mirror_down_addr, data);
            }

            PRG_START..=PRG_END => panic!("Attempt to write to ROM"),

            _ => {
                // println!("Ignoring memory write at address {addr:#x}");
            }
        }
    }
}
