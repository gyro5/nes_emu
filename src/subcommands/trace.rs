use crate::{
    bus::Bus,
    cpu::CPU,
    mem::{AddressingMode, Mem},
    opcode::OPCODES_TABLE,
    rom::Rom,
};

pub fn trace(cpu: &mut CPU) -> String {
    let opcode_table = &(*OPCODES_TABLE);

    // Get the next opcode details
    let code = cpu.mem_read(cpu.pc);
    let operand1 = cpu.mem_read(cpu.pc + 1);
    let operand2 = cpu.mem_read(cpu.pc + 2);
    let one_byte_operand = format!("{operand1:02X}");
    let two_byte_operand = format!("{operand1:02X} {operand2:02X}");
    let opcode = opcode_table
        .get(&code)
        .unwrap_or_else(|| panic!("Opcode 0x{code:02X} not recognized."));

    let mode = &opcode.mode;
    let op_addr = match mode {
        AddressingMode::Relative | AddressingMode::NoneAddressing => 0xFFFF,
        _ => {
            // A bit hacky to not have to rewrite the get_operand_address function
            cpu.pc += 1;
            let addr = cpu.get_operand_address(mode);
            cpu.pc -= 1;
            addr.unwrap()
        }
    };

    let (operand_bytes, details) = match mode {
        AddressingMode::Immediate => (one_byte_operand, format!("#${operand1:02X}")),

        AddressingMode::ZeroPage => (
            one_byte_operand,
            format!("${operand1:02X} = {:02X}", cpu.mem_read(operand1 as u16)),
        ),

        AddressingMode::ZeroPageX => (
            one_byte_operand,
            format!(
                "${:02X},X @ {:02X} = {:02X}",
                operand1,
                operand1.wrapping_add(cpu.register_x),
                cpu.mem_read(op_addr)
            ),
        ),

        AddressingMode::ZeroPageY => (
            one_byte_operand,
            format!(
                "${:02X},Y @ {:02X} = {:02X}",
                operand1,
                operand1.wrapping_add(cpu.register_y),
                cpu.mem_read(op_addr)
            ),
        ),

        AddressingMode::Absolute => (
            two_byte_operand,
            format!(
                "${operand2:02X}{operand1:02X} = {:02X}",
                cpu.mem_read(op_addr)
            ),
        ),

        AddressingMode::AbsoluteX => (
            two_byte_operand,
            format!(
                "${:02X}{:02X},X @ {:04X} = {:02X}",
                operand2,
                operand1,
                op_addr,
                cpu.mem_read(op_addr)
            ),
        ),

        AddressingMode::AbsoluteY => (
            two_byte_operand,
            format!(
                "${:02X}{:02X},Y @ {:04X} = {:02X}",
                operand2,
                operand1,
                op_addr,
                cpu.mem_read(op_addr)
            ),
        ),

        AddressingMode::IndirectX => (
            one_byte_operand,
            format!(
                "(${:02X},X) @ {:02X} = {:04X} = {:02X}",
                operand1,
                operand1.wrapping_add(cpu.register_x),
                op_addr,
                cpu.mem_read(op_addr)
            ),
        ),

        AddressingMode::IndirectY => (
            one_byte_operand,
            format!(
                "(${:02X}),Y = {:04X} @ {:04X} = {:02X}",
                operand1,
                op_addr.wrapping_sub(cpu.register_y as u16),
                op_addr,
                cpu.mem_read(op_addr)
            ),
        ),

        AddressingMode::Relative | AddressingMode::NoneAddressing => match code {
            0xD0 | 0x70 | 0x50 | 0x30 | 0xF0 | 0xB0 | 0x90 | 0x10 => {
                // Branching address, operand1 is the offset
                // Extra +1 because normally the pc is incremented
                let branch_addr = cpu.pc.wrapping_add(1 + 1).wrapping_add(operand1 as u16);
                (one_byte_operand, format!("${:04X}", branch_addr))
            }

            // Unconditional JMP | Subroutine JSR
            0x4C | 0x20 => (two_byte_operand, format!("${operand2:02X}{operand1:02X}")),

            // JMP with 6502 bug
            0x6C => {
                let mem_address = cpu.mem_read_u16(cpu.pc + 1);

                let indirect_ref = if mem_address & 0x00FF == 0x00FF {
                    let lo = cpu.mem_read(mem_address);
                    let hi = cpu.mem_read(mem_address & 0xFF00);
                    (hi as u16) << 8 | (lo as u16)
                } else {
                    cpu.mem_read_u16(mem_address)
                };

                (
                    two_byte_operand,
                    format!("(${mem_address:04X}) = {indirect_ref:04X}"),
                )
            }

            0x0a | 0x4a | 0x2a | 0x6a => ("".to_string(), "A".to_string()),

            _ => ("".to_string(), "".to_string()),
        },
    };

    format!(
        "{:04X}  {:02X} {:6} {} {:27} A:{:02X} X:{:02X} Y:{:02X} P:{:02X} SP:{:02X}",
        cpu.pc,
        code,
        operand_bytes,
        opcode.name,
        details,
        cpu.register_a,
        cpu.register_x,
        cpu.register_y,
        cpu.status.bits(),
        cpu.sp
    )
}

pub fn run(rom_path: &str, start: Option<u16>) {
    // Load the game into a byte vector, then create a Rom
    let bytes: Vec<u8> = std::fs::read(rom_path).unwrap();
    let rom = Rom::new(&bytes).unwrap();

    // Create the bus and the CPU
    let bus = Bus::new(rom, |_,_,_| {});
    let mut cpu = CPU::new(bus);

    // Prepare to run the trace
    cpu.reset();
    if let Some(start_addr) = start {
        cpu.pc = start_addr;
    }

    // Run the trace
    cpu.run_with_callback(|cpu| {
        println!("{}", trace(cpu));
    });
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::bus::Bus;
    use crate::mem::Mem;
    use crate::rom::test::dummy_rom;

    #[test]
    fn test_format_trace() {
        let mut bus = Bus::new(dummy_rom(), |_,_,_| {});
        bus.mem_write(100, 0xa2);
        bus.mem_write(101, 0x01);
        bus.mem_write(102, 0xca);
        bus.mem_write(103, 0x88);
        bus.mem_write(104, 0x00);

        let mut cpu = CPU::new(bus);
        cpu.pc = 0x64;
        cpu.register_a = 1;
        cpu.register_x = 2;
        cpu.register_y = 3;
        let mut result: Vec<String> = vec![];
        cpu.run_with_callback(|cpu| {
            result.push(trace(cpu));
        });
        assert_eq!(
            "0064  A2 01     LDX #$01                        A:01 X:02 Y:03 P:24 SP:FD",
            result[0]
        );
        assert_eq!(
            "0066  CA        DEX                             A:01 X:01 Y:03 P:24 SP:FD",
            result[1]
        );
        assert_eq!(
            "0067  88        DEY                             A:01 X:00 Y:03 P:26 SP:FD",
            result[2]
        );
    }

    #[test]
    fn test_format_mem_access() {
        let mut bus = Bus::new(dummy_rom(), |_,_,_| {});
        // ORA ($33), Y
        bus.mem_write(100, 0x11);
        bus.mem_write(101, 0x33);

        //data
        bus.mem_write(0x33, 0x00);
        bus.mem_write(0x34, 0x04);

        //target cell
        bus.mem_write(0x400, 0xAA);

        let mut cpu = CPU::new(bus);
        cpu.pc = 0x64;
        cpu.register_y = 0;
        let mut result: Vec<String> = vec![];
        cpu.run_with_callback(|cpu| {
            result.push(trace(cpu));
        });
        assert_eq!(
            "0064  11 33     ORA ($33),Y = 0400 @ 0400 = AA  A:00 X:00 Y:00 P:24 SP:FD",
            result[0]
        );
    }
}
