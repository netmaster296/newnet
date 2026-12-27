-- Wireshark Lua Dissector for newnet Wire Protocol v2 ("NEW1")
-- Install: copy to ~/.local/lib/wireshark/plugins/ or %APPDATA%\Wireshark\plugins\

local newnet = Proto("newnet", "newnet Encrypted Session Layer v2")

local ptype_names = {
    [0] = "HANDSHAKE1 (Noise IK msg1 + cookie)",
    [1] = "HANDSHAKE2 (Noise IK msg2)",
    [2] = "DATA (ChaCha20-Poly1305 encrypted frame)",
    [3] = "COOKIE (Stateless return-routability MAC)"
}

local f_magic   = ProtoField.string("newnet.magic",   "Magic")
local f_version = ProtoField.uint8("newnet.version",  "Wire Version", base.DEC)
local f_ptype   = ProtoField.uint8("newnet.type",     "Packet Type",  base.DEC, ptype_names)
local f_conn_id = ProtoField.uint64("newnet.conn_id", "Connection ID", base.HEX)
local f_seq     = ProtoField.uint64("newnet.seq",     "Packet Number (Seq)", base.DEC)
local f_len     = ProtoField.uint16("newnet.len",     "Body Length",  base.DEC)
local f_keygen  = ProtoField.uint64("newnet.key_gen", "Key Generation (seq / 1000)", base.DEC)
local f_cookie  = ProtoField.bytes("newnet.cookie",   "Return-Routability Cookie (16B)")
local f_eph     = ProtoField.bytes("newnet.ephemeral","Noise Ephemeral Public Key (X25519, 32B)")
local f_ct      = ProtoField.bytes("newnet.ciphertext","AEAD Ciphertext")
local f_tag     = ProtoField.bytes("newnet.tag",      "Poly1305 Auth Tag (16B)")

newnet.fields = {
    f_magic, f_version, f_ptype, f_conn_id, f_seq, f_len,
    f_keygen, f_cookie, f_eph, f_ct, f_tag
}

function newnet.dissector(tvb, pinfo, tree)
    local total_len = tvb:len()
    if total_len < 24 then return 0 end
    if tvb(0, 4):string() ~= "NEW1" then return 0 end

    pinfo.cols.protocol = "NEWNETv2"
    local version = tvb(4, 1):uint()
    local ptype   = tvb(5, 1):uint()
    local conn_id = tvb(6, 8):le_uint64()
    local seq     = tvb(14, 8):le_uint64()
    local bodylen = tvb(22, 2):le_uint()

    local tname = ptype_names[ptype] or string.format("UNKNOWN(%d)", ptype)
    pinfo.cols.info = string.format("v%d %s conn=0x%s seq=%s len=%d",
        version, tname, tostring(conn_id), tostring(seq), bodylen)

    local sub = tree:add(newnet, tvb(), "newnet Wire Protocol v2")
    sub:add(f_magic, tvb(0, 4))
    sub:add(f_version, tvb(4, 1))
    sub:add(f_ptype, tvb(5, 1))
    sub:add_le(f_conn_id, tvb(6, 8))
    sub:add_le(f_seq, tvb(14, 8))
    sub:add_le(f_len, tvb(22, 2))

    if total_len > 24 then
        local body = tvb(24, total_len - 24)
        if ptype == 0 and body:len() >= 48 then
            sub:add(f_cookie, body(0, 16))
            sub:add(f_eph, body(16, 32))
            sub:add(f_ct, body(48, body:len() - 48))
        elseif ptype == 1 and body:len() == 48 then
            sub:add(f_eph, body(0, 32))
            sub:add(f_tag, body(32, 16))
        elseif ptype == 3 and body:len() == 16 then
            sub:add(f_cookie, body(0, 16))
        elseif ptype == 2 and body:len() >= 16 then
            sub:add(f_keygen, seq / UInt64(1000))
            if body:len() > 16 then
                sub:add(f_ct, body(0, body:len() - 16))
            end
            sub:add(f_tag, body(body:len() - 16, 16))
        end
    end
    return total_len
end

local udp_table = DissectorTable.get("udp.port")
udp_table:add(4002, newnet)
