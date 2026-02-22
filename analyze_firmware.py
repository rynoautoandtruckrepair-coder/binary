#!/usr/bin/env python3
import binascii
import struct

def analyze_firmware(filename):
    print(f"Analyzing {filename}...")
    
    with open(filename, 'rb') as f:
        data = f.read()
    
    print(f"File size: {len(data)} bytes ({len(data)/(1024*1024):.2f} MB)")
    print(f"\nFirst 64 bytes (hex):")
    print(data[:64].hex())
    
    print(f"\nFirst 64 bytes (text representation):")
    try:
        print(data[:64].decode('ascii', errors='replace'))
    except:
        print("Cannot decode as ASCII")
    
    # Look for common firmware signatures
    signatures = {
        b'IPL_': 'IPL (Initial Program Loader) header',
        b'U-Boot': 'U-Boot bootloader',
        b'BOOT': 'Generic BOOT signature',
        b'\x7fELF': 'ELF executable',
        b'RIFF': 'RIFF container',
        b'\x89PNG': 'PNG image',
        b'\xff\xd8': 'JPEG image',
    }
    
    print(f"\nSearching for known signatures:")
    for sig, desc in signatures.items():
        if sig in data[:1024]:
            offset = data[:1024].find(sig)
            print(f"  Found '{sig}' at offset 0x{offset:04x}: {desc}")
    
    # Check for common firmware header patterns
    print(f"\nHeader analysis:")
    # Look for size fields
    if len(data) >= 8:
        possible_size = struct.unpack('<I', data[4:8])[0]
        print(f"  Possible size field at offset 4: 0x{possible_size:08x} ({possible_size} bytes)")
        
        possible_size_be = struct.unpack('>I', data[4:8])[0]
        print(f"  Possible size field (big-endian) at offset 4: 0x{possible_size_be:08x} ({possible_size_be} bytes)")
    
    # Check for ARM instructions (common in embedded firmware)
    print(f"\nFirst few instructions (likely ARM):")
    for i in range(0, min(32, len(data)), 4):
        instruction = struct.unpack('<I', data[i:i+4])[0]
        print(f"  0x{i:04x}: 0x{instruction:08x}")
    
    # Look for repeating patterns (possible corruption indicators)
    print(f"\nChecking for corruption patterns...")
    # Check for large runs of the same byte
    for byte_val in range(256):
        byte_seq = bytes([byte_val]) * 1024
        if byte_seq in data:
            count = data.count(byte_seq)
            print(f"  Warning: Found {count} instances of 1024 consecutive 0x{byte_val:02x} bytes")
    
    # Calculate checksum
    crc32 = binascii.crc32(data)
    print(f"\nCRC32 checksum: 0x{crc32:08x}")
    
    # Look for embedded strings
    print(f"\nSearching for readable strings (length > 4):")
    strings = []
    current_string = ""
    for byte in data[:8192]:  # Check first 8KB for strings
        if 32 <= byte <= 126:  # Printable ASCII
            current_string += chr(byte)
        else:
            if len(current_string) > 4:
                strings.append(current_string)
            current_string = ""
    
    for s in strings[:20]:  # Show first 20 strings
        print(f"  {s}")

if __name__ == "__main__":
    analyze_firmware("neoread02.bin")