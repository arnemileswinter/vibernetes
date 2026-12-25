//! What the commands print. The macros here take the place of std's in the whole program:
//! whoever reads the output may stop early, as `head` does, and the command then still
//! finishes what it does and ends with the code it would have ended with.

use std::fmt::Arguments;
use std::io::{ErrorKind, Write};

macro_rules! print {
    ($($text:tt)*) => {
        $crate::output::write(&mut std::io::stdout().lock(), format_args!($($text)*))
    };
}

macro_rules! println {
    ($($text:tt)*) => {
        print!("{}\n", format_args!($($text)*))
    };
}

macro_rules! eprintln {
    ($($text:tt)*) => {
        $crate::output::write(
            &mut std::io::stderr().lock(),
            format_args!("{}\n", format_args!($($text)*)),
        )
    };
}

/// # Panics
/// The output is lost for any reason but that nobody reads it, such as a full disk.
pub fn write(output: &mut impl Write, text: Arguments<'_>) {
    match output.write_fmt(text) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::BrokenPipe => {}
        Err(error) => panic!("failed printing: {error}"),
    }
}

#[cfg(test)]
mod tests {
    use std::io;

    use super::*;

    struct Failing(ErrorKind);

    impl Write for Failing {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(self.0.into())
        }

        fn flush(&mut self) -> io::Result<()> {
            Err(self.0.into())
        }
    }

    #[test]
    fn output_that_nobody_reads_is_dropped() {
        write(&mut Failing(ErrorKind::BrokenPipe), format_args!("text"));
    }

    #[test]
    #[should_panic(expected = "failed printing")]
    fn output_that_is_lost_is_told() {
        write(&mut Failing(ErrorKind::StorageFull), format_args!("text"));
    }
}
