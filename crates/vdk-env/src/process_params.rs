pub const PROCESS_PARAMS_BASE: u64 = 0x5_0001_0000;
pub const PROCESS_PARAMS_SIZE: usize = 0x400;

#[derive(Debug, Clone)]
pub struct ProcessParameters {
    pub image_path: String,        // e.g. "C:\\app.exe"
    pub command_line: String,      // e.g. "\"C:\\app.exe\" arg1 arg2"
    pub current_directory: String, // e.g. "C:\\Users\\user\\"
}

impl ProcessParameters {
    pub fn new(image_path: &str, command_line: &str, current_dir: &str) -> Self {
        Self {
            image_path: image_path.to_string(),
            command_line: command_line.to_string(),
            current_directory: current_dir.to_string(),
        }
    }

    /// Serialize to bytes (for writing into emulated memory)
    pub fn to_bytes(&self) -> Vec<u8> {
        let mut buf = vec![0u8; PROCESS_PARAMS_SIZE];
        // MaximumLength at offset 0x00
        buf[0x00..0x04].copy_from_slice(&(PROCESS_PARAMS_SIZE as u32).to_le_bytes());
        // Length at offset 0x04
        buf[0x04..0x08].copy_from_slice(&(PROCESS_PARAMS_SIZE as u32).to_le_bytes());

        // Store strings inline starting at offset 0x100
        // CurrentDirectory UNICODE_STRING at offset 0x38
        // ImagePathName UNICODE_STRING at offset 0x58
        // CommandLine UNICODE_STRING at offset 0x68

        let mut str_offset: usize = 0x100;

        // CurrentDirectory
        let cur_dir_addr = PROCESS_PARAMS_BASE + str_offset as u64;
        let cur_dir_utf16: Vec<u16> = self.current_directory.encode_utf16().collect();
        let cur_dir_byte_len = (cur_dir_utf16.len() * 2) as u16;
        buf[0x38..0x3A].copy_from_slice(&cur_dir_byte_len.to_le_bytes());
        buf[0x3A..0x3C].copy_from_slice(&(cur_dir_byte_len + 2).to_le_bytes());
        buf[0x40..0x48].copy_from_slice(&cur_dir_addr.to_le_bytes());
        for c in &cur_dir_utf16 {
            if str_offset + 2 <= PROCESS_PARAMS_SIZE {
                buf[str_offset..str_offset + 2].copy_from_slice(&c.to_le_bytes());
                str_offset += 2;
            }
        }
        str_offset += 2; // null terminator space

        // ImagePathName
        let img_addr = PROCESS_PARAMS_BASE + str_offset as u64;
        let img_utf16: Vec<u16> = self.image_path.encode_utf16().collect();
        let img_byte_len = (img_utf16.len() * 2) as u16;
        buf[0x58..0x5A].copy_from_slice(&img_byte_len.to_le_bytes());
        buf[0x5A..0x5C].copy_from_slice(&(img_byte_len + 2).to_le_bytes());
        buf[0x60..0x68].copy_from_slice(&img_addr.to_le_bytes());
        for c in &img_utf16 {
            if str_offset + 2 <= PROCESS_PARAMS_SIZE {
                buf[str_offset..str_offset + 2].copy_from_slice(&c.to_le_bytes());
                str_offset += 2;
            }
        }
        str_offset += 2;

        // CommandLine
        let cmd_addr = PROCESS_PARAMS_BASE + str_offset as u64;
        let cmd_utf16: Vec<u16> = self.command_line.encode_utf16().collect();
        let cmd_byte_len = (cmd_utf16.len() * 2) as u16;
        buf[0x68..0x6A].copy_from_slice(&cmd_byte_len.to_le_bytes());
        buf[0x6A..0x6C].copy_from_slice(&(cmd_byte_len + 2).to_le_bytes());
        buf[0x70..0x78].copy_from_slice(&cmd_addr.to_le_bytes());
        for c in &cmd_utf16 {
            if str_offset + 2 <= PROCESS_PARAMS_SIZE {
                buf[str_offset..str_offset + 2].copy_from_slice(&c.to_le_bytes());
                str_offset += 2;
            }
        }

        buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_process_params_size() {
        let params = ProcessParameters::new(
            "C:\\app.exe",
            "\"C:\\app.exe\" --test",
            "C:\\Users\\user\\",
        );
        let bytes = params.to_bytes();
        assert_eq!(bytes.len(), PROCESS_PARAMS_SIZE);
    }

    #[test]
    fn test_process_params_header() {
        let params = ProcessParameters::new("C:\\app.exe", "C:\\app.exe", "C:\\");
        let bytes = params.to_bytes();

        // MaximumLength at offset 0x00
        let max_len = u32::from_le_bytes(bytes[0x00..0x04].try_into().unwrap());
        assert_eq!(max_len, PROCESS_PARAMS_SIZE as u32);

        // Length at offset 0x04
        let len = u32::from_le_bytes(bytes[0x04..0x08].try_into().unwrap());
        assert_eq!(len, PROCESS_PARAMS_SIZE as u32);
    }

    #[test]
    fn test_process_params_current_directory() {
        let params = ProcessParameters::new("C:\\app.exe", "C:\\app.exe", "C:\\Users\\");
        let bytes = params.to_bytes();

        // CurrentDirectory UNICODE_STRING at offset 0x38
        let cur_dir_len = u16::from_le_bytes(bytes[0x38..0x3A].try_into().unwrap());
        let expected: Vec<u16> = "C:\\Users\\".encode_utf16().collect();
        let expected_byte_len = (expected.len() * 2) as u16;
        assert_eq!(cur_dir_len, expected_byte_len);

        // Buffer pointer at offset 0x40
        let buf_ptr = u64::from_le_bytes(bytes[0x40..0x48].try_into().unwrap());
        assert_eq!(buf_ptr, PROCESS_PARAMS_BASE + 0x100);

        // Verify the string data at offset 0x100
        let mut decoded = Vec::new();
        let mut off = 0x100;
        for _ in 0..expected.len() {
            let ch = u16::from_le_bytes(bytes[off..off + 2].try_into().unwrap());
            decoded.push(ch);
            off += 2;
        }
        assert_eq!(decoded, expected);
    }

    #[test]
    fn test_process_params_image_path() {
        let params = ProcessParameters::new("C:\\app.exe", "C:\\app.exe", "C:\\");
        let bytes = params.to_bytes();

        // ImagePathName UNICODE_STRING at offset 0x58
        let img_len = u16::from_le_bytes(bytes[0x58..0x5A].try_into().unwrap());
        let expected: Vec<u16> = "C:\\app.exe".encode_utf16().collect();
        let expected_byte_len = (expected.len() * 2) as u16;
        assert_eq!(img_len, expected_byte_len);

        // Buffer pointer should come after current_directory string data
        let img_ptr = u64::from_le_bytes(bytes[0x60..0x68].try_into().unwrap());
        assert!(img_ptr > PROCESS_PARAMS_BASE + 0x100);
    }

    #[test]
    fn test_process_params_command_line() {
        let params = ProcessParameters::new(
            "C:\\app.exe",
            "\"C:\\app.exe\" --verbose",
            "C:\\",
        );
        let bytes = params.to_bytes();

        // CommandLine UNICODE_STRING at offset 0x68
        let cmd_len = u16::from_le_bytes(bytes[0x68..0x6A].try_into().unwrap());
        let expected: Vec<u16> = "\"C:\\app.exe\" --verbose".encode_utf16().collect();
        let expected_byte_len = (expected.len() * 2) as u16;
        assert_eq!(cmd_len, expected_byte_len);
    }
}
