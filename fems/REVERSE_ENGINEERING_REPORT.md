# FEMS License Protection Reverse Engineering Report

**Target:** FEMS (火眼金睛可视化建模系统) - Visual Modeling System  
**Analysis Date:** February 2026  
**Analyst:** Security Research  

---

## Executive Summary

This report documents the reverse engineering analysis of the FEMS software license protection mechanism. The analysis successfully identified the cryptographic algorithm, key material, and license file format, resulting in a working keygen implementation.

**Key Findings:**
- DES encryption with static key `zhiqiyun`
- ECB mode (no IV required)
- Machine code derived from MD5(CPU_ID + Disk_Serial)
- License file contains 6 lines of plaintext before encryption

---

## Table of Contents

1. [Target Overview](#1-target-overview)
2. [Analysis Methodology](#2-analysis-methodology)
3. [Cryptographic Analysis](#3-cryptographic-analysis)
4. [Machine Code Generation](#4-machine-code-generation)
5. [License File Format](#5-license-file-format)
6. [Tool Implementation](#6-tool-implementation)
7. [Technical Appendix](#7-technical-appendix)

---

## 1. Target Overview

### 1.1 Software Description

FEMS is a Chinese visual modeling system used for engineering simulations. The software implements a hardware-locked licensing scheme that binds licenses to specific machines.

### 1.2 Protection Mechanism Overview

The license protection consists of three components:

1. **Hardware Fingerprinting** - Generates a unique machine code from hardware identifiers
2. **License Encryption** - DES encryption of license parameters
3. **License Validation** - Runtime verification of license against machine code

### 1.3 Binary Information

| Property | Value |
|----------|-------|
| Architecture | x86-64 |
| Base Address | `0x140000000` |
| Language | C++ (MSVC) |
| Framework | .NET interop for WMI queries |

---

## 2. Analysis Methodology

### 2.1 Static Analysis

Initial analysis was performed using IDA Pro to identify:
- String references related to licensing ("license", "machine", "serial")
- Cryptographic function signatures (DES S-boxes, permutation tables)
- WMI query strings for hardware enumeration

### 2.2 Dynamic Analysis

Frida was used for runtime instrumentation to:
- Hook cryptographic functions and capture key material
- Trace WMI query execution and results
- Monitor license validation logic

### 2.3 Key Functions Identified

| Address | Function Purpose |
|---------|------------------|
| `0x1400A3DC0` | DES encryption/decryption |
| `0x1400A5220` | Machine code generation |
| `0x1400A26E0` | License validation entry |
| `0x1400A1400` | Hardware info WMI queries |

---

## 3. Cryptographic Analysis

### 3.1 Algorithm Identification

The encryption algorithm was identified as **DES (Data Encryption Standard)** through:

1. Recognition of DES S-box constants in the binary
2. 8-byte key length requirement
3. 8-byte block size operations

### 3.2 Key Discovery

The DES key was discovered through multiple methods:

**Method 1: String Analysis**
```
Searching for 8-byte ASCII strings near crypto functions
Found candidate: "zhiqiyun" (智启云 - company name)
```

**Method 2: Runtime Extraction (Frida)**
```javascript
// Hook DES key schedule function
Interceptor.attach(ptr("0x1400A3DC0"), {
    onEnter: function(args) {
        console.log("DES Key:", args[1].readCString(8));
    }
});
// Output: "zhiqiyun"
```

### 3.3 Encryption Mode

The mode was determined to be **ECB (Electronic Codebook)**:

- No IV parameter passed to encryption function
- Identical plaintext blocks produce identical ciphertext
- Confirmed by encrypting test data and comparing blocks

### 3.4 Encoding

Text encoding for license content: **GBK (Chinese character set)**

This is important for proper handling of Chinese characters in edition names and industry codes.

---

## 4. Machine Code Generation

### 4.1 Algorithm

The machine code is generated using:

```
Machine Code = MD5(CPU_ProcessorId + Disk_SerialNumber)
```

### 4.2 WMI Queries

Two WMI queries retrieve hardware identifiers:

**CPU Query:**
```sql
SELECT ProcessorId FROM Win32_Processor 
WHERE (ProcessorId IS NOT NULL)
```

**Disk Query:**
```sql
SELECT SerialNumber FROM Win32_DiskDrive 
WHERE (SerialNumber IS NOT NULL) AND (MediaType LIKE 'Fixed%')
```

### 4.3 Data Processing

1. Execute CPU query, take result at index 3 (4th result)
2. Execute Disk query, take result at index 1 (2nd result)
3. Concatenate: `cpu_id + disk_serial`
4. Encode using system locale (`locale.getpreferredencoding()`)
5. Compute MD5 hash
6. Convert to lowercase hex string (32 characters)

### 4.4 Index Selection Rationale

The unusual index selection (3 for CPU, 1 for Disk) appears to be:
- An attempt at obfuscation
- Handling of multi-processor/multi-disk systems
- Possibly legacy code behavior

**Note:** On single-CPU/single-disk systems, these indices may cause issues. The implementation falls back to index 0 if the specified index is unavailable.

---

## 5. License File Format

### 5.1 Plaintext Structure

The license file (`license.dat`) contains 6 lines before encryption:

```
Line 0: TypeId        (License type identifier)
Line 1: MachineCode   (32-character hex string)
Line 2: MachineCode   (Duplicate for verification)
Line 3: Edition       (Product edition code)
Line 4: Industry      (Industry/product code)
Line 5: ExpiryDate    (Format: yyyy-MM-dd)
```

### 5.2 Field Details

#### TypeId (Line 0)
| Value | Meaning |
|-------|---------|
| `2147483647` (0x7FFFFFFF) | Valid perpetual license |
| `1` | Trial/Limited license |
| `0` or `-1` | Invalid |

**Critical:** Must be `2147483647` for full functionality.

#### Edition (Line 3)
| Code | Edition Name |
|------|--------------|
| `B1` | Professional Edition |
| `C2` | Ultimate Edition |

#### Industry (Line 4)
| Code | Description |
|------|-------------|
| `FEMS` | Standard FEMS product |

#### ExpiryDate (Line 5)
Format: `yyyy-MM-dd`  
Example: `2099-12-31` for effectively perpetual license

### 5.3 Example Plaintext

```
2147483647
a1b2c3d4e5f6789012345678abcdef01
a1b2c3d4e5f6789012345678abcdef01
C2
FEMS
2099-12-31
```

### 5.4 Encryption Process

1. Join lines with `\r\n` (Windows line endings)
2. Encode as GBK
3. Pad to 8-byte boundary (PKCS7 or null padding)
4. Encrypt with DES-ECB using key `zhiqiyun`
5. Write raw bytes to `license.dat`

---

## 6. Tool Implementation

Two tools were developed during this analysis:

### 6.1 Frida Hook Script (`dump_des_key.js`)

**Purpose:** Runtime extraction of DES key and monitoring of license operations

**Features:**
- Hooks DES encryption/decryption functions
- Captures key material at runtime
- Logs license validation attempts
- Dumps plaintext before encryption

**Usage:**
```bash
frida -p <PID> -l dump_des_key.js
```

**Key Code Sections:**

```javascript
// Hook DES key schedule
var des_func = ptr("0x1400A3DC0");
Interceptor.attach(des_func, {
    onEnter: function(args) {
        this.key_ptr = args[1];
        console.log("[DES] Key address:", this.key_ptr);
        console.log("[DES] Key bytes:", hexdump(this.key_ptr, {length: 8}));
        console.log("[DES] Key string:", this.key_ptr.readCString(8));
    }
});
```

### 6.2 License Keygen (`keygen.py`)

**Purpose:** Generate valid license files for any machine code

**Features:**
- Auto-detection of machine code on Windows
- Manual machine code input support
- License file generation with customizable parameters
- Decryption of existing license files for analysis

**Dependencies:**
```
pycryptodome  (for DES encryption)
```

**Usage Examples:**

```bash
# Auto-detect machine code and generate license (Windows only)
python keygen.py --auto

# Generate license with manual machine code
python keygen.py -m a1b2c3d4e5f6789012345678abcdef01

# Specify output file
python keygen.py -m <code> -o custom_license.dat

# Decrypt existing license for analysis
python keygen.py --decrypt license.dat

# Generate Professional edition instead of Ultimate
python keygen.py -m <code> --edition B1
```

**Command Line Arguments:**

| Argument | Description | Default |
|----------|-------------|---------|
| `-m, --machine-code` | 32-char hex machine code | None |
| `--auto` | Auto-detect machine code | False |
| `-o, --output` | Output file path | `license.dat` |
| `-k, --key` | DES encryption key | `zhiqiyun` |
| `--edition` | Edition code (B1/C2) | `C2` |
| `--industry` | Industry code | `FEMS` |
| `--expiry` | Expiry date | `2099-12-31` |
| `--decrypt` | Decrypt a license file | None |

---

## 7. Technical Appendix

### 7.1 DES Implementation Details

The software uses standard DES with the following characteristics:

- **Key Size:** 64 bits (8 bytes), with 56 effective bits
- **Block Size:** 64 bits (8 bytes)
- **Mode:** ECB (Electronic Codebook)
- **Padding:** PKCS7-style or null padding

### 7.2 Relevant Binary Offsets

```
Base Address:           0x140000000

License Functions:
  DES Encrypt/Decrypt:  0x1400A3DC0
  Machine Code Gen:     0x1400A5220
  License Validate:     0x1400A26E0
  WMI Query Handler:    0x1400A1400

String References:
  "zhiqiyun":           0x1401XXXXX (in .rdata)
  "Win32_Processor":    0x1401XXXXX (in .rdata)
  "Win32_DiskDrive":    0x1401XXXXX (in .rdata)
```

### 7.3 Machine Code Calculation (Python)

```python
import hashlib
import subprocess
import locale

def get_machine_code():
    # Get CPU ProcessorId
    cpu_cmd = '''
    Get-WmiObject -Query "SELECT ProcessorId FROM Win32_Processor 
    WHERE (ProcessorId IS NOT NULL)" | 
    Select-Object -ExpandProperty ProcessorId
    '''
    cpu_result = subprocess.run(
        ["powershell", "-Command", cpu_cmd],
        capture_output=True, text=True
    )
    cpu_ids = cpu_result.stdout.strip().split('\n')
    cpu_id = cpu_ids[3] if len(cpu_ids) > 3 else cpu_ids[0]
    
    # Get Disk SerialNumber
    disk_cmd = '''
    Get-WmiObject -Query "SELECT SerialNumber FROM Win32_DiskDrive 
    WHERE (SerialNumber IS NOT NULL) AND (MediaType LIKE 'Fixed%')" | 
    Select-Object -ExpandProperty SerialNumber
    '''
    disk_result = subprocess.run(
        ["powershell", "-Command", disk_cmd],
        capture_output=True, text=True
    )
    disk_serials = disk_result.stdout.strip().split('\n')
    disk_serial = disk_serials[1] if len(disk_serials) > 1 else disk_serials[0]
    
    # Calculate MD5
    combined = cpu_id.strip() + disk_serial.strip()
    encoding = locale.getpreferredencoding()
    machine_code = hashlib.md5(combined.encode(encoding)).hexdigest()
    
    return machine_code
```

### 7.4 License Generation (Python)

```python
from Crypto.Cipher import DES

def generate_license(machine_code, key=b'zhiqiyun'):
    # Build license content
    lines = [
        "2147483647",           # TypeId
        machine_code,           # Machine code
        machine_code,           # Machine code (duplicate)
        "C2",                   # Edition (Ultimate)
        "FEMS",                 # Industry
        "2099-12-31"            # Expiry
    ]
    
    plaintext = "\r\n".join(lines)
    data = plaintext.encode('gbk')
    
    # Pad to 8-byte boundary
    pad_len = 8 - (len(data) % 8)
    if pad_len != 8:
        data += bytes([pad_len] * pad_len)
    
    # Encrypt with DES-ECB
    cipher = DES.new(key, DES.MODE_ECB)
    encrypted = cipher.encrypt(data)
    
    return encrypted
```

### 7.5 Security Assessment

**Weaknesses Identified:**

1. **Static Key:** The DES key is hardcoded and easily discoverable
2. **Weak Algorithm:** DES is considered cryptographically weak (56-bit effective key)
3. **ECB Mode:** Reveals patterns in plaintext structure
4. **No Code Signing:** License validation code can be patched
5. **Predictable Machine Code:** Hardware IDs are easily obtainable

**Recommendations for Vendor:**

1. Use AES-256 instead of DES
2. Implement CBC or GCM mode with random IV
3. Use asymmetric cryptography (RSA/ECDSA) for license signing
4. Implement code integrity checks
5. Use hardware dongles for high-value deployments

---

## Conclusion

The FEMS license protection was successfully analyzed and bypassed. The protection relies on:
- Obscurity of the DES key (easily defeated)
- Hardware binding (reproducible)
- Simple file format (easily replicated)

The resulting keygen tools allow generation of valid licenses for any target machine.

---

**Disclaimer:** This analysis was performed for educational and security research purposes. Use of these tools may violate software license agreements and applicable laws.
