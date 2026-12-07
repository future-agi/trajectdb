//! Pure-Rust Protobuf wire-format decoder and encoder (proto3 wire types 0, 1, 2, 5).
//! Powers native binary OTLP/HTTP (`application/x-protobuf`) trace ingestion.

use crate::codec::varint;
use crate::error::{DbError, Result};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum WireType {
    Varint = 0,
    Fixed64 = 1,
    LengthDelimited = 2,
    Fixed32 = 5,
}

pub struct ProtoReader<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> ProtoReader<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    pub fn is_eof(&self) -> bool {
        self.pos >= self.data.len()
    }

    pub fn read_tag(&mut self) -> Result<Option<(u32, WireType)>> {
        if self.pos >= self.data.len() {
            return Ok(None);
        }
        let tag = varint::decode_u64(self.data, &mut self.pos)
            .map_err(|e| DbError::Protobuf(e.to_string()))?;
        let raw_field = tag >> 3;
        if raw_field == 0 || raw_field > u32::MAX as u64 {
            return Err(DbError::Protobuf(format!("invalid protobuf field number {raw_field}")));
        }
        let field_num = raw_field as u32;
        let wire = match tag & 0x7 {
            0 => WireType::Varint,
            1 => WireType::Fixed64,
            2 => WireType::LengthDelimited,
            5 => WireType::Fixed32,
            other => return Err(DbError::Protobuf(format!("unsupported wire type {other}"))),
        };
        Ok(Some((field_num, wire)))
    }

    pub fn read_varint(&mut self) -> Result<u64> {
        varint::decode_u64(self.data, &mut self.pos).map_err(|e| DbError::Protobuf(e.to_string()))
    }

    pub fn read_fixed64(&mut self) -> Result<u64> {
        if self.pos + 8 > self.data.len() {
            return Err(DbError::Protobuf("truncated fixed64".into()));
        }
        let v = u64::from_le_bytes(self.data[self.pos..self.pos + 8].try_into().unwrap());
        self.pos += 8;
        Ok(v)
    }

    pub fn read_fixed32(&mut self) -> Result<u32> {
        if self.pos + 4 > self.data.len() {
            return Err(DbError::Protobuf("truncated fixed32".into()));
        }
        let v = u32::from_le_bytes(self.data[self.pos..self.pos + 4].try_into().unwrap());
        self.pos += 4;
        Ok(v)
    }

    pub fn read_bytes(&mut self) -> Result<&'a [u8]> {
        let len_u64 = self.read_varint()?;
        let len = usize::try_from(len_u64)
            .map_err(|_| DbError::Protobuf("length-delimited field exceeds usize".into()))?;
        let end = self
            .pos
            .checked_add(len)
            .ok_or_else(|| DbError::Protobuf("length-delimited field overflow".into()))?;
        if end > self.data.len() {
            return Err(DbError::Protobuf("truncated length-delimited field".into()));
        }
        let slice = &self.data[self.pos..end];
        self.pos = end;
        Ok(slice)
    }

    pub fn read_string(&mut self) -> Result<String> {
        let b = self.read_bytes()?;
        String::from_utf8(b.to_vec())
            .map_err(|e| DbError::Protobuf(format!("invalid utf8 string: {e}")))
    }

    pub fn skip(&mut self, wire: WireType) -> Result<()> {
        match wire {
            WireType::Varint => {
                self.read_varint()?;
            }
            WireType::Fixed64 => {
                self.read_fixed64()?;
            }
            WireType::LengthDelimited => {
                self.read_bytes()?;
            }
            WireType::Fixed32 => {
                self.read_fixed32()?;
            }
        }
        Ok(())
    }
}

pub struct ProtoWriter {
    pub buf: Vec<u8>,
}

impl Default for ProtoWriter {
    fn default() -> Self {
        Self::new()
    }
}

impl ProtoWriter {
    pub fn new() -> Self {
        Self { buf: Vec::new() }
    }

    fn write_tag(&mut self, field: u32, wire: WireType) {
        let tag = ((field as u64) << 3) | (wire as u64);
        varint::encode_u64(tag, &mut self.buf);
    }

    pub fn write_varint(&mut self, field: u32, val: u64) {
        self.write_tag(field, WireType::Varint);
        varint::encode_u64(val, &mut self.buf);
    }

    pub fn write_fixed64(&mut self, field: u32, val: u64) {
        self.write_tag(field, WireType::Fixed64);
        self.buf.extend_from_slice(&val.to_le_bytes());
    }

    pub fn write_double(&mut self, field: u32, val: f64) {
        self.write_fixed64(field, val.to_bits());
    }

    pub fn write_bytes(&mut self, field: u32, data: &[u8]) {
        self.write_tag(field, WireType::LengthDelimited);
        varint::encode_u64(data.len() as u64, &mut self.buf);
        self.buf.extend_from_slice(data);
    }

    pub fn write_string(&mut self, field: u32, s: &str) {
        self.write_bytes(field, s.as_bytes());
    }

    pub fn write_message(&mut self, field: u32, msg_bytes: &[u8]) {
        self.write_bytes(field, msg_bytes);
    }

    pub fn into_bytes(self) -> Vec<u8> {
        self.buf
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_proto_roundtrip() {
        let mut w = ProtoWriter::new();
        w.write_string(1, "invoke_agent");
        w.write_varint(2, 123456);
        w.write_fixed64(7, 1_700_000_000_000_000_000);
        w.write_bytes(9, &[0xDE, 0xAD, 0xBE, 0xEF]);

        let mut r = ProtoReader::new(&w.buf);
        let mut s = String::new();
        let mut v = 0;
        let mut f = 0;
        let mut b = Vec::new();
        while let Some((field, wire)) = r.read_tag().unwrap() {
            match (field, wire) {
                (1, WireType::LengthDelimited) => s = r.read_string().unwrap(),
                (2, WireType::Varint) => v = r.read_varint().unwrap(),
                (7, WireType::Fixed64) => f = r.read_fixed64().unwrap(),
                (9, WireType::LengthDelimited) => b = r.read_bytes().unwrap().to_vec(),
                _ => r.skip(wire).unwrap(),
            }
        }
        assert_eq!(s, "invoke_agent");
        assert_eq!(v, 123456);
        assert_eq!(f, 1_700_000_000_000_000_000);
        assert_eq!(b, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    }
}
