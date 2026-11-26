import fs from 'node:fs/promises';
import path from 'node:path';
import { pathToFileURL } from 'node:url';
import { Presentation, PresentationFile } from '@oai/artifact-tool';

const ROOT='C:/Users/vijin/Documents/Data-Security-Algorithm';
const BUILD=path.join(ROOT,'.ppt-build');
process.env.RUNTIME_NODE_MODULES='C:/Users/vijin/.cache/codex-runtimes/codex-primary-runtime/dependencies/node/node_modules';
const SKILL='C:/Users/vijin/.codex/plugins/cache/openai-primary-runtime/presentations/26.1011.51657/skills/presentations';
const PY='C:/Users/vijin/.cache/codex-runtimes/codex-primary-runtime/dependencies/python/python.exe';
const E=JSON.parse(await fs.readFile(path.join(BUILD,'evidence.json'),'utf8'));
const P=Presentation.create({slideSize:{width:1280,height:720}});
const C={bg:'#F3F3E9',ink:'#13281F',green:'#216A42',muted:'#50665B',pale:'#DFE8D6',white:'#FFFFFF'};
const F={title:'Georgia',body:'Segoe UI',code:'Consolas'};
const owners=[];
let no=0;
function text(s,value,x,y,w,h,size=28,opts={}) {
 const q=s.shapes.add({geometry:'textbox',name:opts.name||`text-${s.shapes.items.length}`,position:{left:x,top:y,width:w,height:h},fill:'none',line:{fill:'none',width:0}});
 q.text=value;
 q.text.style={typeface:opts.mono?F.code:opts.title?F.title:F.body,fontSize:size,color:opts.color||C.ink,bold:!!opts.bold,wrap:'square',autoFit:'none',insets:0,verticalAlignment:'top',...opts.style};
 return q;
}
function slide(title,section,notes,sources,dark=false) {
 const s=P.slides.add(); no++;
 s.background.fill=dark?C.ink:C.bg;
 text(s,section.toUpperCase(),64,34,1110,30,17,{color:dark?'#BBD3B2':C.green,bold:true});
 text(s,title,64,92,1152,110,46,{title:true,color:dark?C.bg:C.ink,name:'slide-title'});
 text(s,`HELIXLOCK  /  LAYER ONE`,64,675,1040,22,14,{color:dark?'#BBD3B2':C.muted});
 text(s,String(no).padStart(2,'0'),1160,673,56,24,17,{color:dark?'#BBD3B2':C.muted,style:{alignment:'right'}});
 s.speakerNotes.text=notes+'\n\nSources: '+sources.map(f=>ROOT+'/'+f).join('; ')+'\nImplementation snapshot: 17 October 2026. Example key is public demonstration data.';
 return s;
}
function blocks(s,items,{x=64,y=224,w=1152,step=122,size=29,dark=false}={}) {
 items.forEach((item,i)=>{text(s,item[0],x,y+i*step,w,42,size,{bold:true,color:dark?C.bg:C.ink});text(s,item[1],x,y+46+i*step,w,65,24,{color:dark?'#C5D5C5':C.muted});});
}
function table(s,values,widths,{y=226,h=330,size=24}={}) {
 const t=s.tables.add({rows:values.length,columns:values[0].length,left:64,top:y,width:1152,height:h,values,columnWidths:widths});
 t.borders.assign({fill:'#B5C3B2',width:0.6,style:'solid'});
 for(let r=0;r<values.length;r++)for(let c=0;c<values[0].length;c++){
   const cell=t.getCell(r,c);cell.fill=r===0?C.ink:(r%2?C.bg:'#E9EEDF');
   cell.text.style={typeface:F.body,fontSize:size,bold:r===0,color:r===0?C.bg:C.ink,insets:12,verticalAlignment:'middle'};
 }
 owners.push(no);return t;
}
function code(s,value,{y=235,size=25,h=352}={}){return text(s,value,64,y,1152,h,size,{mono:true});}
function caption(s,value,y=605){text(s,value,64,y,1152,54,23,{color:C.green});}

// 01
{
const s=slide('Layer One','HelixLock / technical walkthrough','Layer One is the implemented byte-processing component of this repository. This presentation explains the current Python code and FastAPI interface, then walks through an exact encryption and decryption example. The focus is understanding the implementation, not claiming a security certification. The project describes a future Layer Two; it is not present in the current API.', ['layer1/cipher.py','api/main.py'],true);
text(s,'Inside the encryption engine',64,240,1080,90,52,{title:true,color:C.bg});
text(s,'Text and bytes · Key derivation · Reversible operations\nWorked example · API walkthrough · Current limits',64,374,1080,120,30,{color:'#C5D5C5'});
text(s,'Implementation guide  /  17 October 2026',64,582,1050,38,23,{color:'#BBD3B2'});
}
// 02
{
const s=slide('What Layer One does','Overview','The public Python functions receive bytes and a symmetric key. Encryption pads the data, splits it into blocks, transforms each block independently and joins the results. Decryption repeats key derivation and reverses the transforms before removing padding. The API adds conversion from JSON text or hex. Both sides need the same master key and block size. Layer Two remains a planned extension, not an available layer option.', ['layer1/cipher.py','api/schemas.py']);
blocks(s,[['A reversible transformation of bytes','Arbitrary-length input becomes ciphertext in fixed-size blocks.'],['One master key for encryption and decryption','The master key deterministically supplies each block’s subkey, mask and rotation.'],['An experimental component of HelixLock','The current implementation and API support layer1 only; Layer Two is planned.']]);
}
// 03
{
const s=slide('Implementation map','Architecture','The API router is an adapter around the library. Keeping these responsibilities separate matters when explaining the text fix: no change to XOR, XNOR, rotation or padding was needed. The API now explicitly encodes normal text as UTF-8 before passing it to layer1_encrypt. Each module listed here exists in the repository. The orchestrator in cipher.py controls the exact order of operations.', ['api/routers/crypto.py','layer1/cipher.py','layer1/key_schedule.py']);
table(s,[['Component','Responsibility'],['api/schemas.py + routers/crypto.py','Validate requests; convert text / hex; format responses'],['layer1/cipher.py','Orchestrate encryption and decryption'],['layer1/key_gen.py + key_schedule.py','Generate master keys; derive material per block'],['layer1/padding.py','PKCS#7 padding; split and join blocks'],['layer1/operations.py','XOR, XNOR and circular rotation']],[520,632],{h:365,size:23});
}
// 04
{
const s=slide('Text, bytes and hexadecimal','Input representation','The cipher works on bytes, not strings. UTF-8 is the encoding used for plaintext input; hexadecimal is a textual representation of bytes for JSON transport. These are different operations. For ASCII Hello world, the character count happens to equal the byte count. For accented text and emoji it generally does not. If a user supplies deadbeef under plaintext, those eight characters are encoded; it does not become the four bytes de ad be ef.', ['api/routers/crypto.py','api/schemas.py','tests/test_api.py']);
table(s,[['Representation','Hello world example'],['Readable text','Hello world'],['UTF-8 bytes (decimal)','72 101 108 108 111 32 119 111 114 108 100'],['Hex encoding of those bytes','48656c6c6f20776f726c64'],['Original size','11 bytes; 22 hexadecimal characters']],[430,722],{h:310,size:25});
caption(s,'Use plaintext for normal text; use plaintext_hex for binary bytes.');
}
// 05
{
const s=slide('Encryption pipeline','Forward path','First encode text or decode incoming hexadecimal in the API. The library pads the byte sequence to the block size and splits it. For each zero-based block index it derives a subkey, mask and rotation amount. The three transforms run in exactly this order: XOR, XNOR, circular left rotation. Ciphertext blocks are concatenated without an IV or authentication tag. The API converts the resulting bytes to a hex string.', ['layer1/cipher.py','api/routers/crypto.py']);
text(s,'Input bytes  →  PKCS#7 padding  →  16-byte blocks',64,225,1152,64,35,{bold:true});
text(s,'For each block i',64,328,1152,38,23,{color:C.green});
text(s,'XOR with Kᵢ  →  XNOR with Mᵢ  →  Rotate left by sᵢ',64,380,1152,70,34,{bold:true});
text(s,'Join ciphertext blocks  →  Hex-encode for JSON',64,506,1152,64,32);
caption(s,'The master key and block index determine Kᵢ, Mᵢ and sᵢ.');
}
// 06
{
const s=slide('The master key','Key generation','generate_key uses Python secrets.token_bytes. The default is 32 bytes, represented by 64 hex characters. The key-generation API accepts lengths from 1 to 512 bytes. The library accepts any non-empty byte key; that permissive validation is not a guarantee of security. When key_hex is omitted during JSON encryption, the server generates a key and includes it in the response. Use omission rather than explicit null. The repeated a1b2c3d4 key in this deck is intentionally public for reproducibility.', ['layer1/key_gen.py','api/routers/crypto.py','api/schemas.py']);
text(s,'32 bytes  /  256 bits  /  64 hex characters',64,225,1152,76,38,{bold:true});
blocks(s,[['Generate a fresh key','GET /api/v1/generate-key uses secrets.token_bytes by default.'],['Provide or omit key_hex','Omission during encryption generates a key; the response returns the key used.'],['Preserve the key for recovery','Decryption needs the same key. The repeated example key is for demonstration only.']],{y:327,step:103,size:27});
}
// 07
{
const s=slide('Per-block key derivation','HMAC-SHA256 schedule','derive_subkey builds each HMAC message from a context string, an eight-byte big-endian block index and a four-byte big-endian counter starting at one. Digests are concatenated until enough output is available, then truncated. The default 16-byte subkey and mask each use one digest. Rotation uses a separate context, takes four bytes and reduces the big-endian integer modulo eight. Separate contexts separate purposes; they do not make the full cipher secure on their own. The same key and index produce the same material across messages.', ['layer1/key_schedule.py']);
code(s,'HMAC-SHA256(master_key,\n  context || uint64_be(i) || uint32_be(counter))',{size:29,h:100});
table(s,[['Purpose','Context','Output'],['XOR subkey Kᵢ','HelixLock-L1-Subkey','16 bytes'],['XNOR mask Mᵢ','HelixLock-L1-Mask','16 bytes'],['Rotation sᵢ','HelixLock-L1-Shift','4-byte value modulo 8']],[285,530,337],{y:365,h:218,size:23});
caption(s,'Index i starts at 0; counter starts at 1. The rotation is 0–7 bits.');
}
// 08
{
const s=slide('PKCS#7 padding','Preparing the input','Padding is always added, even if the original byte count is already a multiple of the block size. With a 16-byte block, p is between one and sixteen inclusive. Each appended byte equals p. For Hello world, eleven bytes leave five empty positions, so five 05 bytes are appended. Unpadding reads the final byte and checks every byte in the claimed suffix. The padding tells the implementation how much to strip without a separately stored original length.', ['layer1/padding.py']);
text(s,'p = 16 − (input length mod 16)',64,226,1152,60,39,{mono:true});
text(s,'Append p bytes, each with value p',64,309,1152,48,31);
code(s,'Hello world: 11 bytes + 5 padding bytes\n\n48 65 6c 6c 6f 20 77 6f 72 6c 64  05 05 05 05 05',{y:408,size:29,h:145});
caption(s,'A 16-byte input receives a complete extra block of sixteen 0x10 bytes.');
}
// 09
{
const s=slide('Block splitting and output size','16-byte blocks','For default block size B=16, the padded length is 16 times (floor(n/16)+1), including for empty input. Every transform preserves the length of its block. Blocks use zero-based positions and are processed independently. A 40-byte input produces 48 ciphertext bytes across three blocks. JSON hex takes two characters per ciphertext byte, so textual response length must not be confused with binary length. The library exposes a block_size argument from 1 to 255 for padding; the API uses 16.', ['layer1/padding.py','layer1/cipher.py']);
table(s,[['Input bytes','Padding bytes','Blocks','Ciphertext bytes'],['0','16','1','16'],['11','5','1','16'],['16','16','2','32'],['40','8','3','48']],[300,300,250,302],{h:300,size:27});
text(s,'ciphertext length = 16 × (floor(n / 16) + 1)',64,563,1152,58,30,{mono:true,color:C.green});
}
// 10
{
const s=slide('Operation 1: XOR','Bitwise transformation','XOR operates byte by byte between equal-length blocks. A bit is one if the two corresponding input bits differ. Applying the same subkey again restores the original block, because each key bit is applied twice. This explains reversibility, not full encryption strength. In the worked example, the first byte 0x48 XOR 0x86 becomes 0xCE. The implementation checks both types and equal lengths before applying Python bitwise XOR.', ['layer1/operations.py']);
table(s,[['Data bit','Key bit','XOR'],['0','0','0'],['0','1','1'],['1','0','1'],['1','1','0']],[300,300,552],{h:285,size:28});
code(s,'48 XOR 86 = ce       (hexadecimal)\n(P XOR K) XOR K = P',{y:550,size:29,h:95});
}
// 11
{
const s=slide('Operation 2: XNOR','Bitwise transformation','XNOR is bitwise NOT of XOR within the byte width. The Python implementation uses (b XOR m) XOR 0xFF rather than an unbounded complement. Its output bit is one when the two input bits are equal. Applying XNOR twice with the same mask returns the input. In the worked example, 0xCE XNOR 0xDC gives 0xED. XNOR with a fixed mask is affine and must not be described as a nonlinear substitution layer.', ['layer1/operations.py']);
table(s,[['Data bit','Mask bit','XNOR'],['0','0','1'],['0','1','0'],['1','0','0'],['1','1','1']],[300,300,552],{h:285,size:28});
code(s,'ce XNOR dc = (ce XOR dc) XOR ff = ed\nXNOR(XNOR(P, M), M) = P',{y:550,size:28,h:95});
}
// 12
{
const s=slide('Operation 3: circular rotation','Bit movement','The pipeline uses block mode, treating a 16-byte block as a single 128-bit big-endian integer. It rotates left by the derived amount and wraps outgoing bits to the other end. No bits are discarded, unlike a plain logical shift. The helper supports a separate per-byte mode, but cipher.py does not use that mode. Shift zero is allowed and leaves the data unchanged. The eight-bit display here is a simplified example to show wrap-around, not the size used by the API.', ['layer1/operations.py','layer1/cipher.py']);
text(s,'The complete 128-bit block rotates as one unit',64,227,1152,78,35,{bold:true});
code(s,'Illustration with 8 bits, rotating left by 2:\n\n10110001  →  11000110\n\nInverse: rotate right by the same amount',{y:345,size:32,h:230});
caption(s,'Actual Layer One: block mode; derived rotation sᵢ ranges from 0 to 7.');
}
// 13
{
const s=slide('Decryption reverses the order','Reverse path','The decryption order must be reversed. First rotate right, then apply XNOR with the same mask, then XOR with the same subkey. The same master key and block index regenerate all required values. After every block is recovered, join the blocks and validate/remove PKCS#7 padding. Only the API then attempts UTF-8 decoding. The library itself returns arbitrary bytes, including binary files. A mismatched key or corrupted data may cause padding validation to fail, but some incorrect outputs can have valid padding.', ['layer1/cipher.py','api/routers/crypto.py']);
text(s,'Ciphertext blocks',64,225,1152,48,30,{color:C.green});
text(s,'Rotate right  →  XNOR with Mᵢ  →  XOR with Kᵢ',64,307,1152,82,37,{bold:true});
text(s,'Join blocks  →  Validate and remove padding',64,427,1152,68,33);
text(s,'Recovered bytes  →  UTF-8 text, when valid',64,531,1152,68,33);
}
// 14
{
const s=slide('Worked example: inputs and key material','Hello world / block 0','All hex values on the next slides were computed by the current implementation and checked against the local API. The example key is the four-byte sequence a1 b2 c3 d4 repeated eight times, making 32 bytes. The original message is eleven UTF-8 bytes and becomes one padded block. All three derived values shown here belong to block index zero. Different inputs that use the same key and block index reuse this material; the schedule has no message nonce.', ['layer1/key_schedule.py','layer1/padding.py','brag-output/api-demo-evidence.json']);
text(s,'Plaintext: Hello world    •    Block index: 0',64,224,1152,48,30,{bold:true});
code(s,`Master key (32 bytes; public example):\n${E.key}\n\nXOR subkey K₀: ${E.subkey}\nXNOR mask  M₀: ${E.mask}\nRotation   s₀: ${E.shift} bits left`,{y:300,size:25,h:280});
caption(s,'This fixed key makes the result reproducible; it is not a secret key for real data.');
}
// 15
{
const s=slide('Worked example: encryption values','Exact forward trace','Read the table from top to bottom. Each row is the full sixteen-byte value after that operation. The padded block is XORed with K0, then XNORed with M0, then circularly rotated left by six bits. The final row is the ciphertext returned by POST /api/v1/encrypt using the fixed demonstration key. All strings here are thirty-two hex characters because the block is sixteen bytes. This is actual output, not an illustrative placeholder.', ['layer1/cipher.py','layer1/operations.py','brag-output/api-demo-evidence.json']);
table(s,[['Stage','16-byte block as hexadecimal'],['PKCS#7 padded input',E.padded_hex],['After XOR with K₀',E.xor],['After XNOR with M₀',E.xnor],['After rotate left by 6',E.ciphertext]],[430,722],{h:320,size:25});
caption(s,'11 input bytes → 16 ciphertext bytes → 32 hex characters in the JSON response.');
}
// 16
{
const s=slide('Worked example: recovery values','Exact inverse trace','Starting with the ciphertext, right rotation by six restores the XNOR output. XNOR with the same mask restores the XOR output, and XOR with the same subkey restores the padded input. The final five bytes are all 05, so unpadding strips precisely that suffix. The remaining bytes decode as Hello world. This matches the full API response shown later; do not confuse these intermediate internal values with JSON request fields.', ['layer1/cipher.py','layer1/padding.py','brag-output/api-demo-evidence.json']);
table(s,[['Inverse step','Recovered value as hexadecimal'],['Rotate right by 6',E.xnor],['XNOR with the same M₀',E.xor],['XOR with the same K₀',E.padded_hex],['Remove five 05 bytes',E.plaintext_hex]],[430,722],{h:320,size:25});
caption(s,'UTF-8 decoding of the final 11 bytes gives “Hello world”.');
}
// 17
{
const s=slide('API surface','FastAPI / local interface','The API prefix for crypto endpoints is /api/v1. Health is at /health outside that prefix. The default documentation page is /docs. All examples in this presentation use layer1; LayerMode currently contains no other values. JSON routes encode binary fields as hex. File routes instead use multipart uploads and return raw application/octet-stream bytes. The server version reported by this checkout is 0.1.0.', ['api/main.py','api/routers/crypto.py','api/routers/health.py']);
table(s,[['Method','Path','Purpose'],['GET','/health','Server readiness'],['GET','/api/v1/generate-key','Generate a master key'],['POST','/api/v1/encrypt','Text or binary JSON input'],['POST','/api/v1/decrypt','Recover text and binary hex'],['POST','/api/v1/encrypt-file','Encrypt uploaded bytes'],['POST','/api/v1/decrypt-file','Recover uploaded file bytes']],[140,510,502],{h:380,size:23});
}
// 18
{
const s=slide('Encrypt: request body','POST /api/v1/encrypt','This is the request sent by a client, not the API response. Supply exactly one non-null plaintext field. Normal text goes in plaintext, and arbitrary bytes go in plaintext_hex. The master key remains hexadecimal. This example explicitly supplies the same 32-byte key used in the worked trace so the ciphertext is predictable. To generate a fresh key, omit key_hex entirely; do not copy this public key into real usage. The layer field defaults to layer1 but is included for clarity.', ['api/schemas.py','api/routers/crypto.py']);
code(s,JSON.stringify({plaintext:'Hello world',key_hex:E.key,layer:'layer1'},null,2),{size:25,h:290});
caption(s,'REQUEST • application/json\nFor a fresh generated key, omit key_hex from the body.',560);
}
// 19
{
const s=slide('Encrypt: response body','200 OK / actual local API output','This is the response returned by the local API for the preceding request. It includes ciphertext_hex and the key used. In this API the key is echoed even when the client supplied it. plaintext_length_bytes counts the unpadded bytes, while ciphertext_length_bytes counts the padded encrypted bytes, not the hex characters. The response does not include the plaintext. Preserve the matching ciphertext and key for decryption; treat returned keys as sensitive outside this deliberately public example.', ['api/schemas.py','api/routers/crypto.py']);
code(s,JSON.stringify(E.encrypt_response,null,2),{size:24,h:330});
caption(s,'RESPONSE • Save the matching ciphertext_hex and key_hex.');
}
// 20
{
const s=slide('Decrypt: request body','POST /api/v1/decrypt','The input to decryption consists of ciphertext_hex, key_hex and optionally the layer selector. It does not take plaintext or plaintext_hex. Copy both strings from the same encryption response. The API decodes the strings to bytes, derives the same block material, reverses the pipeline and removes padding. The ciphertext in this example is exactly one block. A well-formed hex string whose byte count is not divisible by sixteen is rejected before decryption.', ['api/schemas.py','api/routers/crypto.py']);
code(s,JSON.stringify({ciphertext_hex:E.ciphertext,key_hex:E.key,layer:'layer1'},null,2),{size:24,h:300});
caption(s,'REQUEST • Use the same key that produced this ciphertext.');
}
// 21
{
const s=slide('Decrypt: response body','200 OK / actual local API output','This is the successful decryption response. It must be distinguished from the request, which supplies ciphertext_hex and key_hex. The response always preserves original bytes in plaintext_hex. It also supplies plaintext when those bytes are valid UTF-8. For Hello world both representations are available and the original length is eleven bytes. Binary content may have plaintext set to null while the byte recovery still succeeds.', ['api/schemas.py','api/routers/crypto.py']);
code(s,JSON.stringify(E.decrypt_response,null,2),{size:30,h:310});
caption(s,'RESPONSE • plaintext is readable text; plaintext_hex preserves the recovered bytes.');
}
// 22
{
const s=slide('Text and binary input rules','Validation and encoding','Exactly one of plaintext or plaintext_hex must be non-null, including for empty strings. An empty string is a valid input and encrypts to a padding block. Strings that resemble hex remain literal text if passed in plaintext. Non-ASCII text uses UTF-8 and may occupy more bytes than characters. A null plaintext in the decryption response means the recovered bytes are not valid UTF-8; it is not by itself a decryption error. The tests cover these distinctions. Keys and ciphertext continue to use hex encoding.', ['api/schemas.py','api/routers/crypto.py','tests/test_api.py']);
table(s,[['Input / result','Meaning'],['plaintext: "deadbeef"','Eight text bytes, not four binary bytes'],['plaintext_hex: "deadbeef"','Four binary bytes: de ad be ef'],['plaintext: ""','Valid empty message; padding still adds 16 bytes'],['plaintext: "café 🌍"','UTF-8 text: 10 bytes for 6 code points'],['Recovered plaintext: null','Read original bytes from plaintext_hex']],[475,677],{h:355,size:24});
}
// 23
{
const s=slide('File encryption and decryption','Multipart upload flow','File endpoints use the same library but skip JSON text and hex conversion for the file contents. Supply a multipart field named file. An optional X-HelixLock-Key-Hex header provides the encryption key; otherwise it is generated. The encryption response includes that key header and returns raw bytes, usually with an .enc filename. Decryption requires the key header and returns the recovered bytes. Although comments mention streaming, the implementation reads the complete upload and constructs the response in memory. Do not advertise bounded-memory streaming.', ['api/routers/crypto.py']);
blocks(s,[['Upload the original file','POST /api/v1/encrypt-file with multipart field file.'],['Keep the key header','Encryption returns X-HelixLock-Key-Hex and encrypted binary bytes.'],['Upload ciphertext with the same key','POST /api/v1/decrypt-file requires X-HelixLock-Key-Hex.']],{step:108});
caption(s,'Current implementation reads the full file into memory.');
}
// 24
{
const s=slide('Run the project on port 8000','Windows / PowerShell','Run these commands from the repository root. The virtual environment is invoked directly, avoiding PowerShell activation-policy changes. Python 3.11 or newer is documented. Install the dependencies once, then start Uvicorn on loopback port 8000. The backticks in the startup command are PowerShell line continuation characters and must be the final character on their line. For subsequent runs only the startup command is needed. No database or external service is required by the documented local setup.', ['api/README.md','requirements.txt','api/main.py']);
code(s,'# Run from the repository root\npython -m venv .venv\n\n.\\.venv\\Scripts\\python.exe -m pip install -r requirements.txt\n\n.\\.venv\\Scripts\\python.exe -m uvicorn api.main:app `\n  --host 127.0.0.1 --port 8000 --reload',{size:26,h:300});
caption(s,'Open http://127.0.0.1:8000/docs\nHealth check: http://127.0.0.1:8000/health',565);
}
// 25
{
const s=slide('Try the flow in Swagger UI','Interactive walkthrough','This screenshot was captured from the local Swagger documentation during the Layer One demo. Start at /docs, expand POST /api/v1/encrypt and choose Try it out. Select Encrypt normal text. Enter Hello world and a demonstration key, or omit key_hex to generate one. Execute, then copy ciphertext_hex and key_hex into the decrypt endpoint. Confirm plaintext is Hello world and plaintext_length_bytes is eleven. When using generated keys, the exact ciphertext differs from the fixed example in this deck.', ['api/README.md','brag-output/composition/assets/swagger-encrypt.png']);
blocks(s,[['1  Encrypt normal text','Select the text example and send Hello world.'],['2  Copy the returned values','Keep ciphertext_hex and key_hex together.'],['3  Decrypt and compare','Submit both values; confirm the original text.']],{w:660,y:229,step:126,size:27});
const b=await fs.readFile(path.join(ROOT,'brag-output/composition/assets/swagger-encrypt.png'));
s.images.add({blob:b.buffer.slice(b.byteOffset,b.byteOffset+b.byteLength),contentType:'image/png',alt:'Actual local Swagger UI with the encryption endpoint expanded',fit:'contain',position:{left:805,top:202,width:350,height:450}});
}
// 26
{
const s=slide('Validation and test coverage','Functional correctness','The current pytest suite was run on 17 October 2026 and reported 158 passed with one Starlette/httpx deprecation warning. The test suite includes low-level operations and full round trips, API text and binary behavior, invalid inputs and large random payloads. The local API was also checked against the fixed worked example. Passing these tests establishes the tested behavior, not cryptographic security or exhaustive deployment readiness. Some wrong keys can yield valid padding and therefore cannot be reliably detected without authentication.', ['tests/test_layer1.py','tests/test_api.py']);
text(s,'158 tests passed',64,225,1152,82,54,{title:true});
blocks(s,[['Library checks','Padding, derived keys, XOR / XNOR, rotations and byte-for-byte round trips.'],['API checks','Normal text, Unicode, empty input, binary bytes and ambiguous-input rejection.'],['Failure behavior','Malformed JSON fields and invalid padding return errors; padding is not authentication.']],{y:338,step:99,size:26});
}
// 27
{
const s=slide('Current security limits','Implementation boundaries','These points follow directly from the implementation, not a formal cryptanalysis report. With a fixed master key and block index the same material is reused, and there is no per-message nonce. Equal plaintext blocks in the same position across messages therefore produce equal ciphertext. No authentication tag is produced or verified; padding checks do not reliably detect tampering or wrong keys. The master key is supplied to or generated by the server, so this is server-side encryption, not client-held end-to-end encryption. The API returns keys and has no authentication middleware configured in main.py.', ['layer1/cipher.py','layer1/key_schedule.py','api/main.py','api/routers/crypto.py'],true);
blocks(s,[['Deterministic across messages with the same key','There is no nonce; identical bytes at the same block index give identical ciphertext.'],['No authentication tag','Modified ciphertext can pass padding validation and return altered plaintext.'],['The API handles plaintext and keys','This is server-side encryption; a 256-bit key alone does not establish 256-bit security.']],{step:126,dark:true,size:28});
}
// 28
{
const s=slide('Why the transforms are not nonlinear','Technical limitation','Algebraically, XNOR(X,M) equals X XOR M XOR all-ones. Therefore, for a fixed key and block index, XOR followed by XNOR collapses into a single fixed XOR mask. Circular rotation is a linear permutation of bit positions. The difference between two ciphertext blocks is the rotated XOR difference between their plaintext blocks, provided the key/index/rotation are identical. A one-bit change in a fixed-position data block changes one ciphertext bit. HMAC-SHA256 in the key schedule does not introduce nonlinear mixing of the plaintext itself. These observations explain why reversibility tests must not be framed as evidence of a secure modern cipher.', ['layer1/operations.py','layer1/key_schedule.py','layer1/cipher.py']);
code(s,'XNOR(X, M) = X XOR M XOR all_ones\n\nCᵢ = RotateLeft(Pᵢ XOR Kᵢ XOR Mᵢ XOR all_ones, sᵢ)',{size:28,h:180});
text(s,'For the same key and block index:',64,448,1152,42,25,{color:C.green});
code(s,'Cᵢ XOR Cᵢ′ = RotateLeft(Pᵢ XOR Pᵢ′, sᵢ)',{y:503,size:29,h:60});
caption(s,'A one-bit input difference stays a one-bit output difference within that block.');
}
// 29
{
const s=slide('Key points to retain','Recap','The practical understanding is that the API is an encoding adapter around a byte-based reversible library. The pipeline and its inverse are exact; the worked trace and HTTP examples allow another developer to reproduce the behavior. Normal text is now accepted directly as plaintext, while binary hex remains supported. Explain key generation separately from subkey derivation. Preserve the distinction between functionality and security strength, and between implemented Layer One and planned future phases. For a live demonstration use the request and response slides as separate steps.', ['layer1/cipher.py','api/schemas.py','api/README.md']);
blocks(s,[['Bytes are the common input','Text uses UTF-8; binary JSON uses hex; files use raw bytes.'],['The inverse uses the same derived material','Rotate right → XNOR → XOR → validate and remove padding.'],['The demo is reproducible, with explicit limits','The exact API result is verified; the design is experimental and unauthenticated.']],{step:126});
}
// 30
{
const s=slide('Source map and further reading','Project references','All implementation statements in this deck refer to the current local repository. Speaker notes throughout the deck cite the relevant source files. The current code is authoritative when README prose or comments overstate a property: in particular, distinct derivation inputs do not guarantee unique rotation values, rotation alone is not diffusion, and Response with a full byte body is not streaming encryption. The HTTP examples were exercised against localhost:8000 with a fixed public key. No external product claims or performance benchmarks were used.', ['layer1/cipher.py','layer1/operations.py','layer1/key_schedule.py','api/README.md','tests/test_layer1.py','tests/test_api.py']);
table(s,[['Read this file','For this detail'],['layer1/cipher.py','Forward and inverse pipelines'],['layer1/key_schedule.py','HMAC contexts, block index and counter'],['layer1/operations.py + padding.py','Bit operations and PKCS#7 implementation'],['api/schemas.py + routers/crypto.py','Request / response contracts and validation'],['api/README.md','Setup and local API usage'],['tests/test_layer1.py + test_api.py','Behavioral examples and regression coverage']],[610,542],{h:380,size:23});
}

await fs.mkdir(path.join(BUILD,'renders'),{recursive:true});
await fs.writeFile(path.join(BUILD,'deck.json'),JSON.stringify(P.toProto()));
await (await PresentationFile.exportPptx(P)).save(path.join(BUILD,'candidate.pptx'));
console.log('EXPORTED',P.slides.items.length,'slides');
for (let i=0;i<P.slides.items.length;i++) {
 const png=await P.export({slide:P.slides.items[i],format:'png',scale:1});
 await fs.writeFile(path.join(BUILD,'renders',`slide-${String(i+1).padStart(2,'0')}.png`),new Uint8Array(await png.arrayBuffer()));
 console.log('RENDERED',i+1);
}
const {finalizePresentation}=await import(pathToFileURL(path.join(SKILL,'container_tools/artifact_tool_utils.mjs')).href);
const result=await finalizePresentation({workspaceDir:ROOT,candidatePath:path.join(BUILD,'candidate.pptx'),finalPath:path.join(ROOT,'presentations','HelixLock-Layer-One.pptx'),pythonExecutable:PY,integrityValidatorPath:path.join(SKILL,'container_tools/inspect_presentation_package_integrity.py'),layoutValidatorPath:path.join(SKILL,'container_tools/inspect_presentation_layout_geometry.py'),layoutArgs:['--expected-slide-size-emu','12192000,6858000','--validate-bullet-geometry','--validate-heading-fit',...owners.flatMap(n=>['--require-native-table-slide',String(n)])],requiredNativeTableOwnerSlides:owners,fontPolicy:{basis:'design',families:Object.values(F)},verifyArtifactToolImport:true,receiptPath:path.join(BUILD,'validation.json')});
console.log(JSON.stringify(result));
