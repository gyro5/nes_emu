use crate::bus::{Bus, PRG_START};
use crate::mem::{AddressingMode, Mem};
use crate::opcode::OPCODES_TABLE;
use bitflags::bitflags;

bitflags! {
    /// # Status Register (P) https://www.nesdev.org/wiki/Status_flag
    ///
    ///  7 6 5 4 3 2 1 0
    ///  N V _ B D I Z C
    ///  | |   | | | | +--- Carry Flag
    ///  | |   | | | +----- Zero Flag
    ///  | |   | | +------- Interrupt Disable
    ///  | |   | +--------- Decimal Mode (not used on NES)
    ///  | |   +----------- Break Command
    ///  | +--------------- Overflow Flag
    ///  +----------------- Negative Flag
    ///
    #[derive(Clone)]
    pub struct CpuFlags: u8 {
        const CARRY             = 0b00000001;
        const ZERO              = 0b00000010;
        const INTERRUPT_DISABLE = 0b00000100; // On to allow interupt
        const DECIMAL_MODE      = 0b00001000;
        const BREAK             = 0b00010000;
        const BREAK2            = 0b00100000; // On bc unused
        const OVERFLOW          = 0b01000000;
        const NEGATIVE          = 0b10000000;
    }
}

/// CPU interrupt
mod interrupt {
    #[derive(PartialEq, Eq)]
    pub enum InterruptType {
        NMI,
    }

    #[derive(PartialEq, Eq)]
    pub(super) struct Interrupt {
        pub(super) itype: InterruptType,
        pub(super) vector_address: u16,
        pub(super) break1_flag: bool,
        pub(super) break2_flag: bool,
        pub(super) cpu_cycles: u8,
    }

    pub(super) const NMI: Interrupt = Interrupt {
        itype: InterruptType::NMI,
        vector_address: 0xFFFA,
        break1_flag: false,
        break2_flag: true,
        cpu_cycles: 2,
    };
}

pub struct CPU<'a> {
    pub register_a: u8,
    pub register_x: u8,
    pub register_y: u8,
    pub status: CpuFlags,
    pub pc: u16, // Program counter
    pub sp: u8,  // Stack pointer
    bus: Bus<'a>,
}

// NES 6502 CPU uses stack from 0x1FF to 0x100, but the initial sp is 0xFD
// (Note: stack grows from high to low memory).
// --> See: https://www.nesdev.org/wiki/CPU_power_up_state
const STACK_RESET: u8 = 0xFD;
const STACK_BASE: u16 = 0x100;

impl<'a> Mem for CPU<'a> {
    fn mem_read(&mut self, addr: u16) -> u8 {
        self.bus.mem_read(addr)
    }

    fn mem_write(&mut self, addr: u16, data: u8) {
        self.bus.mem_write(addr, data);
    }
}

impl<'a> CPU<'a> {
    pub fn new(bus: Bus<'a>) -> Self {
        CPU {
            register_a: 0,
            register_x: 0,
            register_y: 0,
            status: CpuFlags::from_bits_truncate(0b0010_0100),
            pc: PRG_START,
            sp: STACK_RESET,
            bus,
        }
    }

    /// Reset the register state of the CPU and load the starting program address
    pub fn reset(&mut self) {
        self.register_a = 0;
        self.register_x = 0;
        self.register_y = 0;
        self.status = CpuFlags::from_bits_truncate(0b0010_0100);
        self.sp = STACK_RESET;

        self.pc = self.mem_read_u16(0xFFFC);
    }

    /// Push 1 byte to the stack
    fn stack_push(&mut self, byte: u8) {
        // Note: sp will always point to the next slot to be used
        self.mem_write(STACK_BASE + self.sp as u16, byte);
        self.sp = self.sp.wrapping_sub(1); // Stack grows down
    }

    /// Pop 1 byte from the stack
    fn stack_pop(&mut self) -> u8 {
        // The value to read is the one right above sp
        self.sp = self.sp.wrapping_add(1);
        self.mem_read(STACK_BASE + self.sp as u16)
    }

    /// Push 2 bytes to the stack
    fn stack_push_u16(&mut self, data: u16) {
        let hi = (data >> 8) as u8;
        let lo = (data & 0xff) as u8;
        self.stack_push(hi);
        self.stack_push(lo);
    }

    /// Pop 2 bytes from the stack
    fn stack_pop_u16(&mut self) -> u16 {
        let lo = self.stack_pop() as u16;
        let hi = self.stack_pop() as u16;
        hi << 8 | lo
    }

    /// Return the address of the operand, depending on the addressing mode,
    /// assuming the PC has been incremented.
    pub fn get_operand_address(&mut self, mode: &AddressingMode) -> Option<u16> {
        match mode {
            AddressingMode::Immediate => Some(self.pc),

            AddressingMode::ZeroPage => Some(self.mem_read(self.pc) as u16),

            AddressingMode::ZeroPageX => {
                let addr = self.mem_read(self.pc);
                Some(addr.wrapping_add(self.register_x) as u16)
            }

            AddressingMode::ZeroPageY => {
                let addr = self.mem_read(self.pc);
                Some(addr.wrapping_add(self.register_y) as u16)
            }

            AddressingMode::Absolute => Some(self.mem_read_u16(self.pc)),

            AddressingMode::AbsoluteX => {
                let addr = self.mem_read_u16(self.pc);
                Some(addr.wrapping_add(self.register_x as u16))
            }

            AddressingMode::AbsoluteY => {
                let addr = self.mem_read_u16(self.pc);
                Some(addr.wrapping_add(self.register_y as u16))
            }

            AddressingMode::IndirectX => {
                let base = self.mem_read(self.pc);
                let ptr_to_addr = base.wrapping_add(self.register_x);

                // self.mem_read_u16(ptr_to_addr as u16)
                let lo = self.mem_read(ptr_to_addr as u16) as u16;
                let hi = self.mem_read(ptr_to_addr.wrapping_add(1) as u16) as u16;
                Some((hi << 8) | lo)
            }

            AddressingMode::IndirectY => {
                let ptr_to_base = self.mem_read(self.pc);

                let lo = self.mem_read(ptr_to_base as u16) as u16;
                let hi = self.mem_read(ptr_to_base.wrapping_add(1) as u16) as u16;
                let base = (hi << 8) | lo;
                Some(base.wrapping_add(self.register_y as u16))
            }

            AddressingMode::Relative => {
                // Note: I can try to use a trick value here to leverage the current behaviour
                // (ie. return an arbitrary address that would trigger page crossing), but
                // that is not a good design.
                None
            }

            AddressingMode::NoneAddressing => {
                // panic!("Mode {mode:?} is not supported.")
                None
            }
        }
    }

    /// Set the zero flag and negative flag according to the result
    fn update_zero_and_neg_flags(&mut self, result: u8) {
        // Zero flag
        if result == 0 {
            self.status.insert(CpuFlags::ZERO);
        } else {
            self.status.remove(CpuFlags::ZERO);
        }

        // Negative flag
        if result & 0b1000_0000 != 0 {
            self.status.insert(CpuFlags::NEGATIVE);
        } else {
            self.status.remove(CpuFlags::NEGATIVE);
        }
    }

    fn set_reg_a(&mut self, value: u8) {
        self.register_a = value;
        self.update_zero_and_neg_flags(self.register_a);
    }

    fn set_reg_x(&mut self, value: u8) {
        self.register_x = value;
        self.update_zero_and_neg_flags(self.register_x);
    }

    fn set_reg_y(&mut self, value: u8) {
        self.register_y = value;
        self.update_zero_and_neg_flags(self.register_y);
    }

    // fn get_byte_by_addr_mode(&mut self, mode: &AddressingMode) -> u8 {
    //     let addr = self.get_operand_address(mode);
    //     self.mem_read(addr)
    // }

    /// Add to register A and set the Z, N, O, C flags
    fn add_to_reg_a(&mut self, operand: u8) {
        let prev_carry: u16 = if self.status.contains(CpuFlags::CARRY) {
            1
        } else {
            0
        };

        // Carry is when unsigned addition results in > 255 (0xFF)
        let u16_sum: u16 = self.register_a as u16 + operand as u16 + prev_carry;
        if u16_sum > 0xFF {
            self.status.insert(CpuFlags::CARRY);
        } else {
            self.status.remove(CpuFlags::CARRY);
        }

        // Overflow: use formular from
        // https://www.righto.com/2012/12/the-6502-overflow-flag-explained.html
        let sum = u16_sum as u8; // "as" will truncate the value
        if (self.register_a ^ sum) & (operand ^ sum) & 0x80 != 0 {
            self.status.insert(CpuFlags::OVERFLOW);
        } else {
            self.status.remove(CpuFlags::OVERFLOW);
        }

        self.set_reg_a(sum);
    }

    /// Add the offset from the next byte to pc if condition is true.
    /// Return true if the branch succeeds.
    fn branch_if(&mut self, condition: bool) -> bool {
        if condition {
            // Need "as i8" to get the negative jump offset, then when cast to u16,
            // the leftmost bit (which is 1) will be extended.
            // If go from u8 straight to u16, the leftmost bits will be 0 (0-extend).
            let offset = self.mem_read(self.pc) as i8;
            self.pc = self.pc.wrapping_add(1).wrapping_add(offset as u16);
            true
        } else {
            false
        }
    }

    /// Compare a value in memory with a register value
    fn compare(&mut self, reg: u8, mode: &AddressingMode) {
        let addr = self.get_operand_address(mode);
        let value = self.mem_read(addr.unwrap());
        self.update_zero_and_neg_flags(reg.wrapping_sub(value));
        if reg >= value {
            self.status.insert(CpuFlags::CARRY);
        } else {
            self.status.remove(CpuFlags::CARRY);
        }
    }

    /// Handle interrupt
    fn handle_interrupt(&mut self, interrupt: interrupt::Interrupt) {
        // Save current PC
        self.stack_push_u16(self.pc);

        // Set the BREAK flags (see https://www.nesdev.org/wiki/Status_flag)
        // and save the current status
        let mut flag = self.status.clone();
        flag.set(CpuFlags::BREAK, interrupt.break1_flag);
        flag.set(CpuFlags::BREAK2, interrupt.break2_flag);
        self.stack_push(flag.bits());

        // Disable interrupt (while handling the current one)
        self.status.insert(CpuFlags::INTERRUPT_DISABLE);

        // Advance the bus tick (for the number of cycles the CPU took to handle interrupt)
        self.bus.tick(interrupt.cpu_cycles);

        // Jump to the interrupt handling routine
        self.pc = self.mem_read_u16(interrupt.vector_address);
    }

    /// Run with no callback
    pub fn run(&mut self) {
        self.run_with_callback(|_| {});
    }

    /// Run the given program with the callback being called before each instruction
    pub fn run_with_callback<F>(&mut self, mut callback: F)
    where
        F: FnMut(&mut CPU),
    {
        let opcode_table = &(*OPCODES_TABLE);

        loop {
            // Check for interrupt
            if let Some(_nmi) = self.bus.poll_nmi_status() {
                self.handle_interrupt(interrupt::NMI);
            }

            // Run the callback
            callback(self);

            // Get the next opcode
            let code = self.mem_read(self.pc);
            self.pc += 1;
            let save_pc = self.pc;

            let opcode = opcode_table
                .get(&code)
                .unwrap_or_else(|| panic!("Opcode {code:x} not recognized."));
            let mode = &opcode.mode;

            // Get the memory address based on addressing mode (may or may not use)
            let addr = self.get_operand_address(mode);

            // To store the actual number of CPU cycles used
            let mut cpu_cycles = opcode.cycles;
            let mut check_page_crossed = false;
            let mut did_branch = false;

            // println!("{:?}", opcode.name);

            match code {
                // ADC - Add with carry to reg A
                0x69 | 0x65 | 0x75 | 0x6D | 0x7D | 0x79 | 0x61 | 0x71 => {
                    let value = self.mem_read(addr.unwrap());
                    self.add_to_reg_a(value);
                    check_page_crossed = true;
                }

                // AND - Logical AND with reg A
                0x29 | 0x25 | 0x35 | 0x2D | 0x3D | 0x39 | 0x21 | 0x31 => {
                    let value = self.mem_read(addr.unwrap());
                    self.set_reg_a(value & self.register_a);
                    check_page_crossed = true;
                }

                // ASL - Arithmetic Shift Left to reg A
                0x0A => {
                    // Carry is the highest bit of reg A
                    if self.register_a >> 7 == 1 {
                        self.status.insert(CpuFlags::CARRY);
                    } else {
                        self.status.remove(CpuFlags::CARRY);
                    }

                    self.set_reg_a(self.register_a << 1);
                }

                // ASL - Arithmetic Shift Left to memory
                0x06 | 0x16 | 0x0E | 0x1E => {
                    let addr = self.get_operand_address(mode);
                    let value = self.mem_read(addr.unwrap());

                    // Carry (this is different from Rust's overflowing_shl)
                    if value >> 7 == 1 {
                        self.status.insert(CpuFlags::CARRY);
                    } else {
                        self.status.remove(CpuFlags::CARRY);
                    }

                    let result = value << 1;
                    self.mem_write(addr.unwrap(), result);
                    self.update_zero_and_neg_flags(result);
                }

                // BCC - Branch if carry clear
                0x90 => did_branch = self.branch_if(!self.status.contains(CpuFlags::CARRY)),

                // BCS - Branch if carry set
                0xB0 => did_branch = self.branch_if(self.status.contains(CpuFlags::CARRY)),

                // BEQ - Branch if equal (zero)
                0xF0 => did_branch = self.branch_if(self.status.contains(CpuFlags::ZERO)),

                // BIT - Bit test
                0x24 | 0x2C => {
                    let arg = self.mem_read(addr.unwrap());
                    let result = arg & self.register_a;
                    self.update_zero_and_neg_flags(result);

                    // NES wiki: Overflow flag <- bit 6 of mem
                    if arg & 0b0100_0000 != 0 {
                        self.status.insert(CpuFlags::OVERFLOW);
                    } else {
                        self.status.remove(CpuFlags::OVERFLOW);
                    }

                    // NES wiki: Negative flag <- bit 7 of mem
                    if arg & 0b1000_0000 != 0 {
                        self.status.insert(CpuFlags::NEGATIVE);
                    } else {
                        self.status.remove(CpuFlags::NEGATIVE);
                    }
                }

                // BMI - Branch if minus
                0x30 => did_branch = self.branch_if(self.status.contains(CpuFlags::NEGATIVE)),

                // BNE - Branch if not equal
                0xD0 => did_branch = self.branch_if(!self.status.contains(CpuFlags::ZERO)),

                // BPL - Branch if positive
                0x10 => did_branch = self.branch_if(!self.status.contains(CpuFlags::NEGATIVE)),

                // BRK - Break program
                0x00 => {
                    println!("Done running!");
                    return;
                }

                // BVC - Branch if overflow clear
                0x50 => did_branch = self.branch_if(!self.status.contains(CpuFlags::OVERFLOW)),

                // BVS - Branch if overflow set
                0x70 => did_branch = self.branch_if(self.status.contains(CpuFlags::OVERFLOW)),

                // CLC - Clear carry flag
                0x18 => self.status.remove(CpuFlags::CARRY),

                // CLD - Clear decimal mode (decimal mode not used on NES)
                0xD8 => self.status.remove(CpuFlags::DECIMAL_MODE),

                // CLI - Clear interupt disable
                0x58 => self.status.remove(CpuFlags::INTERRUPT_DISABLE),

                // CLV - Clear overflow flag
                0xB8 => self.status.remove(CpuFlags::OVERFLOW),

                // CMP - Compare with reg A
                0xC9 | 0xC5 | 0xD5 | 0xCD | 0xDD | 0xD9 | 0xC1 | 0xD1 => {
                    self.compare(self.register_a, mode);
                    check_page_crossed = true;
                }

                // CPX - Compare with reg X
                0xE0 | 0xE4 | 0xEC => {
                    self.compare(self.register_x, mode);
                }

                // CPY - Compare with reg Y
                0xC0 | 0xC4 | 0xCC => {
                    self.compare(self.register_y, mode);
                }

                // DEC - Decrement memory
                0xC6 | 0xD6 | 0xCE | 0xDE => {
                    let addr = self.get_operand_address(mode);
                    let value = self.mem_read(addr.unwrap());
                    let result = value.wrapping_sub(1);
                    self.mem_write(addr.unwrap(), result);
                    self.update_zero_and_neg_flags(result);
                }

                // DEX - Decrement reg X
                0xCA => self.set_reg_x(self.register_x.wrapping_sub(1)),

                // DEY - Decrement reg Y
                0x88 => self.set_reg_y(self.register_y.wrapping_sub(1)),

                // EOR - XOR reg A and memory
                0x49 | 0x45 | 0x55 | 0x4D | 0x5D | 0x59 | 0x41 | 0x51 => {
                    let value = self.mem_read(addr.unwrap());
                    self.set_reg_a(self.register_a ^ value);
                    check_page_crossed = true;
                }

                // INC - Increment memory
                0xE6 | 0xF6 | 0xEE | 0xFE => {
                    let addr = self.get_operand_address(mode);
                    let value = self.mem_read(addr.unwrap());
                    let result = value.wrapping_add(1);
                    self.mem_write(addr.unwrap(), result);
                    self.update_zero_and_neg_flags(result);
                }

                // INX - Increment reg X
                0xE8 => self.set_reg_x(self.register_x.wrapping_add(1)),

                // INY - Increment reg Y
                0xC8 => self.set_reg_y(self.register_y.wrapping_add(1)),

                // JMP - Jump to address
                0x4C => {
                    let addr = self.mem_read_u16(self.pc);
                    self.pc = addr;
                    // Note: Indirect jump might have problem
                    // --> See: https://www.nesdev.org/obelisk-6502-guide/reference.html#JMP
                }

                // JMP - Jump with 6502 bug
                0x6C => {
                    let mem_address = self.mem_read_u16(self.pc);
                    // let indirect_ref = self.mem_read_u16(mem_address);
                    //6502 bug mode with with page boundary:
                    //  if address $3000 contains $40, $30FF contains $80, and $3100 contains $50,
                    // the result of JMP ($30FF) will be a transfer of control to $4080 rather than $5080 as you intended
                    // i.e. the 6502 took the low byte of the address from $30FF and the high byte from $3000

                    let indirect_ref = if mem_address & 0x00FF == 0x00FF {
                        let lo = self.mem_read(mem_address);
                        let hi = self.mem_read(mem_address & 0xFF00);
                        (hi as u16) << 8 | (lo as u16)
                    } else {
                        self.mem_read_u16(mem_address)
                    };

                    self.pc = indirect_ref;
                }

                // JSR - Jump to subroutine
                0x20 => {
                    // Note: pc is already incremented and points to the address to jump to
                    // after the opcode is read.
                    // ([pc][][next_pc], [pc][] is the address of the subroutine)
                    let next_pc = self.pc + 2;
                    self.stack_push_u16(next_pc - 1); // save the return address
                    self.pc = self.mem_read_u16(self.pc);
                }

                // LDA - Load to reg A
                0xA9 | 0xA5 | 0xB5 | 0xAD | 0xBD | 0xB9 | 0xA1 | 0xB1 => {
                    let value = self.mem_read(addr.unwrap());
                    self.set_reg_a(value);
                    check_page_crossed = true;
                }

                // LDX - Load to reg X
                0xA2 | 0xA6 | 0xB6 | 0xAE | 0xBE => {
                    let value = self.mem_read(addr.unwrap());
                    self.set_reg_x(value);
                    check_page_crossed = true;
                }

                // LDY - Load to reg Y
                0xA0 | 0xA4 | 0xB4 | 0xAC | 0xBC => {
                    let value = self.mem_read(addr.unwrap());
                    self.set_reg_y(value);
                    check_page_crossed = true;
                }

                // LSR - Logical right shift to reg A
                0x4A => {
                    // Bit 0 (to be shifted away) is put in CARRY
                    if self.register_a & 0b0000_0001 != 0 {
                        self.status.insert(CpuFlags::CARRY);
                    } else {
                        self.status.remove(CpuFlags::CARRY);
                    }

                    // Logical shift fills left space with 0
                    self.set_reg_a(self.register_a >> 1);
                }

                // LSR - Logical right shift to memory
                0x46 | 0x56 | 0x4E | 0x5E => {
                    let addr = self.get_operand_address(mode);
                    let value = self.mem_read(addr.unwrap());
                    if value & 0b0000_0001 != 0 {
                        self.status.insert(CpuFlags::CARRY);
                    } else {
                        self.status.remove(CpuFlags::CARRY);
                    }

                    let result = value >> 1;
                    self.mem_write(addr.unwrap(), result);
                    self.update_zero_and_neg_flags(result);
                }

                // NOP - No op
                0xEA => {}

                // ORA - Logical OR
                0x09 | 0x05 | 0x15 | 0x0D | 0x1D | 0x19 | 0x01 | 0x11 => {
                    let value = self.mem_read(addr.unwrap());
                    self.set_reg_a(self.register_a | value);
                    check_page_crossed = true;
                }

                // PHA - Push reg A to stack
                0x48 => {
                    self.stack_push(self.register_a);
                }

                // PHP - Push status byte to stack
                0x08 => {
                    let mut flags = self.status.clone();

                    // 2 break flags always pushed as on.
                    // --> See: https://www.nesdev.org/wiki/Status_flags
                    flags.insert(CpuFlags::BREAK);
                    flags.insert(CpuFlags::BREAK2);

                    self.stack_push(flags.bits());
                }

                // PLA - Pop stack to reg A
                0x68 => {
                    let value = self.stack_pop();
                    self.set_reg_a(value);
                }

                // PLP - Pop stack to status
                0x28 => {
                    let value = self.stack_pop();
                    self.status = CpuFlags::from_bits_retain(value);
                    self.status.remove(CpuFlags::BREAK);
                    self.status.insert(CpuFlags::BREAK2);
                }

                // ROL - Rotate left reg A
                0x2A => {
                    let carry_bit = if self.status.contains(CpuFlags::CARRY) {
                        1
                    } else {
                        0
                    };
                    if self.register_a >> 7 == 1 {
                        self.status.insert(CpuFlags::CARRY);
                    } else {
                        self.status.remove(CpuFlags::CARRY);
                    }
                    self.set_reg_a((self.register_a << 1) | carry_bit);
                }

                // ROL - Rotate left memory
                0x26 | 0x36 | 0x2E | 0x3E => {
                    let addr = self.get_operand_address(mode);
                    let value = self.mem_read(addr.unwrap());

                    let carry_bit = if self.status.contains(CpuFlags::CARRY) {
                        1
                    } else {
                        0
                    };
                    if value >> 7 == 1 {
                        self.status.insert(CpuFlags::CARRY);
                    } else {
                        self.status.remove(CpuFlags::CARRY);
                    }

                    let result = (value << 1) | carry_bit;
                    self.mem_write(addr.unwrap(), result);
                    self.update_zero_and_neg_flags(result);
                }

                // ROR - Rotate right reg A
                0x6A => {
                    let carry_bit = if self.status.contains(CpuFlags::CARRY) {
                        1
                    } else {
                        0
                    };
                    if self.register_a & 0x0000_0001 != 0 {
                        self.status.insert(CpuFlags::CARRY);
                    } else {
                        self.status.remove(CpuFlags::CARRY);
                    }
                    self.set_reg_a((self.register_a >> 1) | (carry_bit << 7));
                }

                // ROR - Rotate right memory
                0x66 | 0x76 | 0x6E | 0x7E => {
                    let addr = self.get_operand_address(mode);
                    let value = self.mem_read(addr.unwrap());

                    let carry_bit = if self.status.contains(CpuFlags::CARRY) {
                        1
                    } else {
                        0
                    };
                    if value & 0x0000_0001 != 0 {
                        self.status.insert(CpuFlags::CARRY);
                    } else {
                        self.status.remove(CpuFlags::CARRY);
                    }

                    let result = (value >> 1) | (carry_bit << 7);
                    self.mem_write(addr.unwrap(), result);
                    self.update_zero_and_neg_flags(result);
                }

                // RTI - Return from interrupt
                0x40 => {
                    // From https://github.com/bugzmanov/nes_ebook/blob/master/code/ch3.3/src/cpu.rs#L709C21-L711C58
                    self.status = CpuFlags::from_bits_retain(self.stack_pop());
                    self.status.remove(CpuFlags::BREAK);
                    self.status.insert(CpuFlags::BREAK2);
                    self.pc = self.stack_pop_u16();
                }

                // RTS - Return from subroutine
                0x60 => {
                    // Because the return address pushed to stack is 1 before
                    // the address of the next instruction.
                    self.pc = self.stack_pop_u16() + 1;
                }

                // SBC - Subtract with carry
                0xE9 | 0xE5 | 0xF5 | 0xED | 0xFD | 0xF9 | 0xE1 | 0xF1 => {
                    // Subtract is plus the two complements of the operand
                    let value = self.mem_read(addr.unwrap()) as i8;
                    self.add_to_reg_a(value.wrapping_neg().wrapping_sub(1) as u8);
                    check_page_crossed = true;
                }

                // SEC- Set carry
                0x38 => self.status.insert(CpuFlags::CARRY),

                // SED - Set decimal flag
                0xF8 => self.status.insert(CpuFlags::DECIMAL_MODE),

                // SEI - Set interupt disable
                0x78 => self.status.insert(CpuFlags::INTERRUPT_DISABLE),

                // STA - Store from A to memory
                0x85 | 0x95 | 0x8d | 0x9d | 0x99 | 0x81 | 0x91 => {
                    let addr = self.get_operand_address(mode);
                    self.mem_write(addr.unwrap(), self.register_a);
                }

                // STX - Store from X to memory
                0x86 | 0x96 | 0x8E => {
                    let addr = self.get_operand_address(mode);
                    self.mem_write(addr.unwrap(), self.register_x);
                }

                // STY - Store from Y to memory
                0x84 | 0x94 | 0x8C => {
                    let addr = self.get_operand_address(mode);
                    self.mem_write(addr.unwrap(), self.register_y);
                }

                // TAX - Transfer A to X
                0xAA => self.set_reg_x(self.register_a),

                // TAY - Transfer A to Y
                0xA8 => self.set_reg_y(self.register_a),

                // TSX - Transfer sp to X
                0xBA => self.set_reg_x(self.sp),

                // TXA - Transfer X to A
                0x8A => self.set_reg_a(self.register_x),

                // TXS - Transfer X to sp
                0x9A => self.sp = self.register_x,

                // TYA - Transfer Y to A
                0x98 => self.set_reg_a(self.register_y),

                _ => {
                    println!("{:02X}", code);
                    todo!() // TODO unofficial opcode
                }
            }

            // Check for page cross
            if check_page_crossed && self.is_page_crossed(addr.unwrap()) {
                cpu_cycles += 1;
            }

            // Check for branching succeeds
            if did_branch {
                cpu_cycles += 1;

                // Check for page cross in the case of Relative addressing
                if let AddressingMode::Relative = mode
                    && (self.pc & 0xFF00 != save_pc & 0xFF00)
                {
                    // The current pc and the next pc are on different page
                    cpu_cycles += 1;
                }
            }

            // Use catch-up method to sync the CPU and other components (PPU,..)
            // See: https://www.nesdev.org/wiki/Catch-up
            self.bus.tick(cpu_cycles);

            // Increment pc according to OpCode size if didn't jump
            if self.pc == save_pc {
                self.pc += (opcode.len - 1) as u16;
            }
        }
    }
}

#[cfg(test)]
mod test {
    use crate::rom;

    use super::*;

    #[test]
    fn test_0xa9_lda_immediate_load_data() {
        let mut cpu = CPU::new(Bus::new(
            rom::test::create_test_rom(vec![0xa9, 0x05, 0x00]),
            |_,_,_| {},
        ));
        cpu.run();
        assert_eq!(cpu.register_a, 0x05);
        assert!(cpu.status.bits() & 0b0000_0010 == 0b00);
        assert!(cpu.status.bits() & 0b1000_0000 == 0);
    }

    #[test]
    fn test_0xa9_lda_zero_flag() {
        let mut cpu = CPU::new(Bus::new(
            rom::test::create_test_rom(vec![0xa9, 0x00, 0x00]),
            |_,_,_| {},
        ));
        cpu.run();
        assert!(cpu.status.bits() & 0b0000_0010 == 0b10);
    }

    #[test]
    fn test_lda_from_memory() {
        let mut cpu = CPU::new(Bus::new(
            rom::test::create_test_rom(vec![0xa5, 0x10, 0x00]),
            |_,_,_| {},
        ));
        cpu.mem_write(0x10, 0x55);
        cpu.run();
        assert_eq!(cpu.register_a, 0x55);
    }

    #[test]
    fn test_0xaa_tax_move_a_to_x() {
        let mut cpu = CPU::new(Bus::new(
            rom::test::create_test_rom(vec![0xa9, 0x12, 0xaa, 0x00]),
            |_,_,_| {},
        ));
        cpu.run();
        assert_eq!(cpu.register_x, 0x12)
    }

    #[test]
    fn test_5_ops_working_together() {
        // LDA #$c0
        // TAX
        // INX
        // BRK
        let mut cpu = CPU::new(Bus::new(
            rom::test::create_test_rom(vec![0xa9, 0xc0, 0xaa, 0xe8, 0x00]),
            |_,_,_| {},
        ));
        cpu.run();
        assert_eq!(cpu.register_x, 0xc1)
    }

    #[test]
    fn test_inx_overflow() {
        let mut cpu = CPU::new(Bus::new(
            rom::test::create_test_rom(vec![0xa9, 0xff, 0xaa, 0xe8, 0xe8, 0x00]),
            |_,_,_| {},
        ));
        cpu.run();
        assert_eq!(cpu.register_x, 1)
    }
}
