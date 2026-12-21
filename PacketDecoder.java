package com.kiradevx.sniffer;

import android.util.Log;
import java.io.ByteArrayOutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.Charset;
import java.nio.charset.StandardCharsets;

public class PacketDecoder {

    private static final String TAG = "PacketDecoder";

    // Convert byte array to Hex String for logging
    public static String bytesToHex(byte[] bytes, int length) {
        StringBuilder sb = new StringBuilder();
        for (int i = 0; i < length && i < bytes.length; i++) {
            String hex = Integer.toHexString(0xff & bytes[i]);
            if (hex.length() == 1) {
                sb.append('0');
            }
            sb.append(hex);
        }
        return sb.toString().toUpperCase();
    }

    // Log raw hex data
    public static void logRawHex(String tag, byte[] data, int length) {
        Log.d(tag, "Raw Data: " + bytesToHex(data, length));
    }

    // Attempt to decode a Protobuf field (Simplified)
    // Protobuf tags are encoded as: (FieldNumber << 3) | WireType
    public static void decodeProtobufTag(byte[] data, int offset) {
        if (offset >= data.length) return;
        
        int b = data[offset] & 0xFF;
        int fieldNumber = b >>> 3;
        int wireType = b & 0x07;
        
        Log.d(TAG, "Found Proto Tag: Field " + fieldNumber + ", Type " + wireType);
        
        // Skip the tag byte and any length bytes (Varints)
        int nextOffset = offset + 1;
        
        // Handle Varint decoding (Length prefix)
        if (wireType == 2) { // Length-delimited
            int len = 0;
            int shift = 0;
            while (nextOffset < data.length) {
                int byteVal = data[nextOffset++] & 0xFF;
                len |= (byteVal & 0x7F) << shift;
                if ((byteVal & 0x80) == 0) break;
                shift += 7;
            }
            Log.d(TAG, "Payload Length: " + len);
            
            // Extract the actual payload
            if (nextOffset + len <= data.length) {
                byte[] payload = new byte[len];
                System.arraycopy(data, nextOffset, payload, 0, len);
                
                // Check if it's text (like a Chat Message)
                try {
                    String text = new String(payload, StandardCharsets.UTF_8);
                    if (text.chars().allMatch(Character::isPrintable)) {
                        Log.d(TAG, "Decoded Text: " + text);
                    }
                } catch (Exception e) {
                    // It's binary, just log hex
                    Log.d(TAG, "Binary Payload: " + bytesToHex(payload, len));
                }
            }
        }
    }
}
