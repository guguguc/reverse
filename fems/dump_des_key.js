/**
 * Frida script to dump DES key from FEMS software at runtime
 * 
 * Usage:
 *   frida -l dump_des_key.js -f "FEMS.exe"
 *   or
 *   frida -l dump_des_key.js -p <pid>
 * 
 * The script hooks the DES encryption/decryption function and dumps:
 *   - DES key (8 bytes)
 *   - Input data
 *   - Output data
 *   - Operation mode (encrypt/decrypt)
 */

'use strict';

// Configuration - adjust base address if needed
const MODULE_NAME = null;  // null = main module, or specify "FEMS.exe"

// Function offsets from binary analysis
const OFFSETS = {
    // Main DES encrypt/decrypt function
    // sub_1400A3DC0(a1, a2_encrypt, a3_cbc, a4_input, a5_output, a6_size, a7_key, a8_keylen)
    des_crypt: 0xA3DC0,
    
    // Key schedule function  
    // sub_1400A4800(a1, a2_schedule, a3_key)
    des_key_schedule: 0xA4800,
    
    // DES round function
    // sub_14009D300(a1, a2_out, a3_in, a4_schedule, a5_encrypt)
    des_round: 0x9D300,
    
    // License file decryption wrapper
    // sub_14009EBD0(a1, a2_output, a3_file, a4_key)
    license_decrypt: 0x9EBD0,
    
    // Get key from database
    // sub_14009F2B0(a1, a2_output)
    get_key: 0x9F2B0,
};

// Globals
let baseAddr = null;
let keyDumped = false;
let lastKey = null;

function getBaseAddress() {
    if (baseAddr !== null) return baseAddr;
    
    if (MODULE_NAME) {
        const mod = Process.getModuleByName(MODULE_NAME);
        baseAddr = mod.base;
    } else {
        // Get main module
        const modules = Process.enumerateModules();
        baseAddr = modules[0].base;
    }
    
    console.log("[*] Base address: " + baseAddr);
    return baseAddr;
}

function dumpHex(ptr, length) {
    if (ptr.isNull()) return "<null>";
    try {
        const bytes = ptr.readByteArray(length);
        if (!bytes) return "<unreadable>";
        
        const arr = new Uint8Array(bytes);
        let hex = "";
        let ascii = "";
        let result = "";
        
        for (let i = 0; i < arr.length; i++) {
            hex += ("0" + arr[i].toString(16)).slice(-2) + " ";
            ascii += (arr[i] >= 32 && arr[i] < 127) ? String.fromCharCode(arr[i]) : ".";
            
            if ((i + 1) % 16 === 0) {
                result += hex + " |" + ascii + "|\n";
                hex = "";
                ascii = "";
            }
        }
        
        if (hex.length > 0) {
            result += hex.padEnd(48) + " |" + ascii + "|";
        }
        
        return result.trim();
    } catch (e) {
        return "<error: " + e + ">";
    }
}

function toHexString(ptr, length) {
    if (ptr.isNull()) return "<null>";
    try {
        const bytes = ptr.readByteArray(length);
        if (!bytes) return "<unreadable>";
        
        const arr = new Uint8Array(bytes);
        return Array.from(arr).map(b => ("0" + b.toString(16)).slice(-2)).join("");
    } catch (e) {
        return "<error: " + e + ">";
    }
}

function toAsciiString(ptr, length) {
    if (ptr.isNull()) return "<null>";
    try {
        const bytes = ptr.readByteArray(length);
        if (!bytes) return "<unreadable>";
        
        const arr = new Uint8Array(bytes);
        let result = "";
        for (let i = 0; i < arr.length; i++) {
            if (arr[i] === 0) break;
            result += (arr[i] >= 32 && arr[i] < 127) ? String.fromCharCode(arr[i]) : ".";
        }
        return result;
    } catch (e) {
        return "<error: " + e + ">";
    }
}

function hookDesFunction() {
    const base = getBaseAddress();
    const desAddr = base.add(OFFSETS.des_crypt);
    
    console.log("[*] Hooking DES function at: " + desAddr);
    
    Interceptor.attach(desAddr, {
        onEnter: function(args) {
            this.a1 = args[0];           // this pointer
            this.encrypt = args[1];       // 1 = encrypt, 0 = decrypt
            this.cbc = args[2];           // CBC mode flag
            this.input = args[3];         // input data pointer
            this.output = args[4];        // output buffer pointer
            this.size = args[5].toInt32(); // data size
            this.key = args[6];           // key pointer
            this.keyLen = args[7].toInt32(); // key length (should be 8)
            
            const mode = this.encrypt.toInt32() ? "ENCRYPT" : "DECRYPT";
            const cbcMode = this.cbc.toInt32() ? "CBC" : "ECB";
            
            console.log("\n" + "=".repeat(60));
            console.log("[DES] " + mode + " (" + cbcMode + " mode)");
            console.log("=".repeat(60));
            
            // Dump the key
            if (this.keyLen >= 8 && !this.key.isNull()) {
                const keyHex = toHexString(this.key, 8);
                const keyAscii = toAsciiString(this.key, 8);
                
                console.log("[KEY] Length: " + this.keyLen);
                console.log("[KEY] Hex: " + keyHex);
                console.log("[KEY] ASCII: " + keyAscii);
                console.log("[KEY] Bytes:\n" + dumpHex(this.key, 8));
                
                // Save key for later use
                lastKey = {
                    hex: keyHex,
                    ascii: keyAscii,
                    bytes: this.key.readByteArray(8)
                };
                
                if (!keyDumped) {
                    console.log("\n[!!!] DES KEY FOUND: " + keyHex);
                    console.log("[!!!] Use this key with keygen.py: python keygen.py -k \"" + keyAscii + "\"");
                    keyDumped = true;
                }
            }
            
            // Dump input data
            if (this.size > 0 && !this.input.isNull()) {
                const dumpSize = Math.min(this.size, 256);
                console.log("\n[INPUT] Size: " + this.size + " bytes");
                console.log("[INPUT] Data:\n" + dumpHex(this.input, dumpSize));
            }
        },
        
        onLeave: function(retval) {
            // Dump output data after operation
            if (this.size > 0 && !this.output.isNull()) {
                const dumpSize = Math.min(this.size, 256);
                console.log("\n[OUTPUT] Data:\n" + dumpHex(this.output, dumpSize));
                
                // Try to decode as string if decrypting
                if (!this.encrypt.toInt32()) {
                    const decoded = toAsciiString(this.output, dumpSize);
                    if (decoded.length > 0) {
                        console.log("[OUTPUT] Decoded: " + decoded);
                    }
                }
            }
            console.log("=".repeat(60) + "\n");
        }
    });
}

function hookKeySchedule() {
    const base = getBaseAddress();
    const addr = base.add(OFFSETS.des_key_schedule);
    
    console.log("[*] Hooking key schedule at: " + addr);
    
    Interceptor.attach(addr, {
        onEnter: function(args) {
            this.schedule = args[1];  // output schedule buffer
            this.key = args[2];       // 8-byte key
            
            console.log("\n[KEY_SCHEDULE] Key input:");
            console.log("  Hex: " + toHexString(this.key, 8));
            console.log("  ASCII: " + toAsciiString(this.key, 8));
        }
    });
}

function hookLicenseDecrypt() {
    const base = getBaseAddress();
    const addr = base.add(OFFSETS.license_decrypt);
    
    console.log("[*] Hooking license decrypt at: " + addr);
    
    Interceptor.attach(addr, {
        onEnter: function(args) {
            this.output = args[1];
            this.file = args[2];
            this.key = args[3];  // QString* containing key
            
            console.log("\n[LICENSE_DECRYPT] Called");
            // Key is passed as QString, try to read it
            if (!this.key.isNull()) {
                // QString structure: pointer to data at offset 0
                try {
                    const dataPtr = this.key.readPointer();
                    if (!dataPtr.isNull()) {
                        // QString data has size at offset 4, then UTF-16 data
                        const size = dataPtr.add(4).readInt();
                        if (size > 0 && size < 100) {
                            const strData = dataPtr.add(8).readUtf16String(size);
                            console.log("[LICENSE_DECRYPT] Key QString: " + strData);
                        }
                    }
                } catch (e) {
                    console.log("[LICENSE_DECRYPT] Could not read key QString: " + e);
                }
            }
        },
        
        onLeave: function(retval) {
            // Try to read decrypted output
            if (!this.output.isNull()) {
                try {
                    const dataPtr = this.output.readPointer();
                    if (!dataPtr.isNull()) {
                        const size = dataPtr.add(4).readInt();
                        if (size > 0 && size < 1000) {
                            const strData = dataPtr.add(8).readUtf16String(size);
                            console.log("[LICENSE_DECRYPT] Decrypted content: " + strData);
                        }
                    }
                } catch (e) {
                    // Ignore errors
                }
            }
        }
    });
}

function hookGetKey() {
    const base = getBaseAddress();
    const addr = base.add(OFFSETS.get_key);
    
    console.log("[*] Hooking getKey at: " + addr);
    
    Interceptor.attach(addr, {
        onEnter: function(args) {
            this.output = args[1];
            console.log("\n[GET_KEY] Called - retrieving DES key from database");
        },
        
        onLeave: function(retval) {
            // Output is QString containing the key
            if (!this.output.isNull()) {
                try {
                    const dataPtr = this.output.readPointer();
                    if (!dataPtr.isNull()) {
                        const size = dataPtr.add(4).readInt();
                        if (size > 0 && size < 100) {
                            // Read as bytes first
                            const bytes = dataPtr.add(8).readByteArray(size);
                            const arr = new Uint8Array(bytes);
                            const hex = Array.from(arr).map(b => ("0" + b.toString(16)).slice(-2)).join("");
                            
                            console.log("[GET_KEY] Key retrieved!");
                            console.log("[GET_KEY] Size: " + size);
                            console.log("[GET_KEY] Hex: " + hex);
                            
                            // Try UTF-16 string
                            try {
                                const strData = dataPtr.add(8).readUtf16String(size);
                                console.log("[GET_KEY] String: " + strData);
                            } catch (e) {}
                        }
                    }
                } catch (e) {
                    console.log("[GET_KEY] Error reading output: " + e);
                }
            }
        }
    });
}

// Export function to manually dump last captured key
function dumpLastKey() {
    if (lastKey) {
        console.log("\n[LAST KEY]");
        console.log("  Hex: " + lastKey.hex);
        console.log("  ASCII: " + lastKey.ascii);
        return lastKey;
    } else {
        console.log("[!] No key captured yet");
        return null;
    }
}

// Main
console.log("=".repeat(60));
console.log("FEMS DES Key Dumper");
console.log("=".repeat(60));

try {
    hookDesFunction();
    hookKeySchedule();
    hookLicenseDecrypt();
    hookGetKey();
    
    console.log("\n[*] All hooks installed successfully!");
    console.log("[*] Waiting for DES operations...");
    console.log("[*] Try opening the registration dialog or loading a license file");
    console.log("\n[*] Call dumpLastKey() to see the last captured key\n");
    
} catch (e) {
    console.log("[!] Error installing hooks: " + e);
    console.log("[!] Make sure the target process is correct");
}

// Export for REPL
rpc.exports = {
    dumpLastKey: dumpLastKey
};
