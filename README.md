# Zeta Decompiler

Decompiler ELF x86-64 (System V) lengkap dengan GUI, ditulis dari nol dengan
Python + PySide6 (Qt6). Target utamanya adalah binary hasil `g++ -O1` sesuai
soal, tetapi binary `-O2`, `-O3`, dan PIE juga sudah didukung sebagai bagian
dari bonus.

Capstone dipakai **hanya sebagai instruction decoder**. Semua bagian yang
membuat sebuah decompiler jadi decompiler, yaitu pemulihan control flow,
pembentukan basic block dan CFG, structuring loop dan if/else, rekonstruksi
ekspresi, pemulihan jump table (switch), pembentukan call graph, sampai
pembuatan kode pseudo-C++, semuanya ditulis sendiri untuk proyek ini.

```
g++ zeta.cpp -O1 -fno-inline -fno-omit-frame-pointer -no-pie -o zeta
python -m decompiler.main zeta
```

## Daftar isi

- [Cara kerja decompiler](#cara-kerja-decompiler)
- [Strategi implementasi](#strategi-implementasi)
- [Panduan build dan menjalankan](#panduan-build-dan-menjalankan)
- [Cara memakai GUI](#cara-memakai-gui)
- [Fitur bonus](#fitur-bonus)
- [Test case dan hasilnya](#test-case-dan-hasilnya)
- [Batasan yang diketahui](#batasan-yang-diketahui)
- [Struktur proyek](#struktur-proyek)

## Cara kerja decompiler

Seluruh pipeline ada di `decompiler/core/` dan sama sekali tidak bergantung
pada GUI, jadi bisa juga dipanggil dari skrip Python biasa.

```
File ELF
   |  elf_loader.py   (pyelftools)
   v
ElfImage            daftar section, tabel simbol fungsi, nama yang sudah
                    di-demangle, peta stub PLT ke nama impor, pembaca
                    string di .rodata
   |  disassembler.py (Capstone, decode saja)
   v
list[Insn]          satu entri per instruksi mesin: alamat, byte opcode,
                    mnemonic, operand, detail dari Capstone
   |  cfg.py
   v
FunctionCFG         partisi basic block berbasis leader, plus edge
                    successor/predecessor. Lompatan yang keluar dari
                    rentang byte fungsi dikenali sebagai tail call
   |  callgraph.py                    |  decompiler.py
   v                                  v
CallGraph (networkx.DiGraph)     DecompiledFunction (teks pseudo-C++
  semua edge call dan tail call,  plus peta alamat sumber per baris)
  di-resolve ke fungsi user,
  impor PLT/libc, atau ditandai
  sebagai indirect
```

### 1. Membaca file ELF (`core/elf_loader.py`)

`pyelftools` membaca tabel section dan `.symtab` (atau `.dynsym` kalau
`.symtab` tidak ada). Setiap simbol `STT_FUNC` yang terdefinisi (bukan
`SHN_UNDEF`) berubah jadi satu `FunctionInfo` berisi alamat, ukuran byte,
nama section, dan nama tampil yang sudah di-demangle lewat `c++filt`.

Stub PLT dipasangkan ke simbol impornya dengan menyusuri `.rela.plt` dan
mencocokkannya ke `.dynsym`. Berkat itu, sebuah `call` ke `.plt.sec` bisa
ditampilkan sebagai `std::operator<<@plt`, bukan sekadar alamat mentah.
Ada juga helper kecil `read_cstring` yang nanti dipakai untuk mengenali
operand `lea reg, [rip+off]` yang menunjuk ke string ber-NUL di `.rodata`,
lalu merendernya sebagai literal string di output.

Satu keputusan penting di lapisan ini: **semua alamat di seluruh tool adalah
alamat virtual link-time**, yaitu angka yang sama dengan yang ditampilkan
`readelf` atau `objdump`. Untuk binary PIE, angka itu relatif terhadap load
base modul. Karena analisisnya murni statis, decompiler tidak pernah butuh
tahu load base yang sebenarnya, sehingga dukungan PIE datang gratis:
`function_at`, resolusi `.rela.plt`, dan perhitungan RIP-relative semuanya
bekerja di ruang alamat relatif-file.

### 2. Disassembly (`core/disassembler.py`)

Pembungkus tipis di atas Capstone (`CS_ARCH_X86`, `CS_MODE_64`, sintaks
Intel, `detail=True`). Capstone dipakai murni untuk mengubah byte menjadi
`(mnemonic, operand, byte opcode, grup instruksi)`. Ia tidak tahu apa itu
fungsi, control flow, atau C.

Tiap instruksi dibungkus dalam `Insn` yang menambahkan properti turunan yang
dipakai di mana-mana: `is_call`, `is_jump`, `is_cond_jump`, `is_ret`,
`branch_target()`, dan `bare_mnemonic` (versi mnemonic tanpa prefiks CET
seperti `notrack`, supaya deteksi `jmp` tidak meleset). `Insn.opcode_hex`
persis isi kolom "opcode" di tab Disassembly.

Kalau simbol fungsi punya ukuran nol (sering terjadi pada binary yang
di-strip sebagian), `_guess_size` mendekode linear sampai ketemu `ret` atau
`hlt` untuk menebak batas fungsi.

### 3. Pembentukan CFG (`core/cfg.py`)

Partisi basic block berbasis leader, cara standar dari buku teks:

- instruksi pertama fungsi adalah leader,
- target dari setiap lompatan intra-fungsi adalah leader,
- instruksi tepat setelah lompatan (bersyarat maupun tidak) atau setelah
  `ret` adalah leader.

Setelah dipotong, blok disambungkan menjadi edge successor dan predecessor.
Untuk `jcc`, urutannya selalu target dulu baru fallthrough. Urutan ini yang
nantinya menentukan warna panah hijau dan merah di flow chart.

Lompatan yang targetnya berada **di luar** rentang byte fungsi tidak dicatat
sebagai edge biasa, melainkan sebagai *tail call*. Ini penting karena `-O2`
dan `-O3` rutin mengubah `call f; ret` di akhir fungsi menjadi `jmp f`.

`call` sengaja tidak memotong blok, karena kontrol selalu kembali ke
instruksi berikutnya.

`Decompiler.strip_canary_edges` jalan sekali per fungsi tepat setelah CFG
selesai dibangun: kalau successor "taken" dari sebuah blok dua-arah isinya
cuma panggilan ke `__stack_chk_fail`, edge itu dihapus. Digabung dengan
`_detect_hidden` (yang juga menyembunyikan instruksi `mov reg, fs:0x28` dan
pembandingnya), seluruh scaffolding stack protector milik GCC hilang bersih
dari hasil rekonstruksi, bukan muncul sebagai cabang palsu
`if (canary_rusak) { ... }`.

### 4. Structuring (`core/decompiler.py`, kelas `_Emitter`)

Ini inti logika decompiler-nya.

1. **Post-dominator** dihitung dengan `networkx.immediate_dominators` di atas
   CFG yang **dibalik**, berakar pada node `EXIT` sintetis (setiap blok yang
   berakhir `ret` atau tail call diberi edge ke `EXIT`). Untuk sebuah cabang
   dua-arah, immediate post-dominator-nya adalah titik terdekat yang pasti
   dicapai kedua lengan cabang, alias titik merge alami sebuah `if` atau
   `if-else`.
2. **Loop natural** dicari dengan cara klasik: edge `u -> v` adalah back edge
   kalau `v` mendominasi `u` (dominance dihitung di CFG arah maju). Badan
   loop adalah semua node yang bisa mencapai `u` tanpa melewati `v` lagi.
3. `emit_region(addr, stop, indent, loop_ctx)` menyusuri CFG dan mengubahnya
   jadi teks:
   - blok dengan satu successor langsung ditempel apa adanya, tanpa kurung
     kurawal,
   - **header loop** jadi `while (true) { ...; if (!cond) break; }`. Bentuk
     ini bukan pilihan estetika, tapi memang bentuk literal loop "rotated"
     hasil `-O1` GCC, di mana tesnya secara fisik ada di bawah,
   - cabang dua-arah jadi `if (cond) { A } else { B }`, atau `if` satu lengan
     kalau salah satu sisinya memang sudah titik merge. Batas emisinya adalah
     post-dominator dari langkah 1,
   - di dalam loop, cabang menuju successor fallthrough tunggal jadi
     `break;`. Loop dengan **lebih dari satu** target keluar (bentuk yang
     dihasilkan `do/while` yang mengandung `return`) memakai `goto` untuk
     exit sekundernya, dan blok tujuannya diantrikan untuk diemisikan setelah
     badan loop. Kalau dipaksa `break` polos, blok yang sebenarnya dituju
     tidak pernah ikut diemisikan dan kodenya hilang diam-diam dari hasil
     rekonstruksi,
   - `jmp reg` yang cocok dengan pola dispatch jump table khas GCC jadi
     `switch`/`case` sungguhan (lihat bagian berikutnya),
   - apa pun yang tidak muat ke bentuk terstruktur akan jatuh ke
     `goto Lxxx;` beserta labelnya. Ini jaring pengaman, bukan jalur normal:
     tujuannya memastikan tool **tidak pernah crash dan tidak pernah membuang
     kode**, hanya kadang hasilnya kurang enak dibaca.

Karena label baru diketahui setelah `goto` pertama muncul, `decompile`
menjalankan dua pass. Pass pertama mengumpulkan `goto_targets`, pass kedua
merender ulang dengan label yang sudah lengkap.

### 5. Terjemahan ekspresi dan statement (`_BlockTranslator`)

Tiap instruksi diterjemahkan lewat tabel `mnemonic -> handler` (`mov`,
operasi aritmetika dan logika, `lea`, `movzx`/`movsx`, `cmp`/`test`, `setcc`,
`cmovcc`, `idiv`/`div`, SSE skalar dan beberapa operasi packed yang umum,
serta `call`). Ada beberapa ide yang membuat hasil `-O1` terbaca sebagai kode,
bukan sebagai dump instruksi satu-satu.

- **Nilai register adalah ekspresi simbolik, bukan instruksi.**
  `mov eax, edi` tidak mencetak baris apa pun. Ia cuma mencatat
  `reg_state['rax'] = 'a1'`. Pembacaan `eax` berikutnya akan mensubstitusi
  ekspresi itu. Sebuah nilai baru dicetak jadi statement kalau punya efek
  yang terlihat, yaitu penyimpanan ke memori, pemanggilan fungsi, atau
  `return`. Inilah yang meringkas `mov eax, edi` + `cmp edi, 1` + `jle`
  menjadi `if (a1 <= 1)` dan `return a1;`, bukan tiga baris pemindahan
  register.
- **Register yang tidak boleh dilipat dimaterialisasi jadi variabel asli**
  (`_Emitter._compute_force_families`). Pelipatan hanya sah kalau sebuah
  nilai punya tepat satu definisi yang mencapai setiap pembacaannya, dan ada
  dua situasi yang merusaknya: keluarga register yang didefinisikan di
  **lebih dari satu basic block** (setelah merge, sebuah pembacaan bisa
  melihat definisi yang mana saja, ini kasus phi node) dan keluarga register
  yang didefinisikan **di dalam loop** (nilainya dibawa antar iterasi). Tepat
  keluarga-keluarga itu yang jadi variabel lokal bergaya `r_rax`, dan setiap
  penulisannya dicetak jadi statement. Sisanya tetap dilipat, jadi kode lurus
  biasa tetap ringkas. Ini bukan soal kosmetik: sebelum aturan ini ada,
  `factorial` versi `-O2` mengembalikan konstanta hasil peeling loop, bukan
  akumulatornya.
- **Semua variabel lokal dideklarasikan di blok atas fungsi**, gaya Hex-Rays,
  bukan di titik penugasan pertamanya. Register atau slot stack yang pertama
  kali ditulis di dalam lengan `if` atau badan loop sangat sering masih hidup
  setelah blok itu selesai, jadi mendeklarasikannya di tempat justru
  menghasilkan referensi ke variabel yang sudah keluar scope.
- Slot stack (`[rbp-N]`) dinamai `var_N`. Offset positif di atas return
  address adalah **argumen yang dikirim lewat stack** (`arg_10` dan
  seterusnya, yaitu parameter ke-7 dan setelahnya di System V), jadi mereka
  ditambahkan ke daftar parameter fungsi, bukan dideklarasikan sebagai lokal.
- `cmp` dan `test` juga tidak mencetak apa pun. Keduanya hanya menyetel
  "pending comparison" yang akan dirender oleh `jcc`, `setcc`, atau `cmovcc`
  berikutnya menjadi perbandingan C sungguhan (`a1 <= 1`, `a1 != 0`, dan
  seterusnya), lengkap dengan operator signed/unsigned/sign-flag yang sesuai
  kode kondisinya. Yang penting, **instruksi aritmetika juga menyetel pending
  comparison itu** ke hasilnya sendiri: `and edi, 1; jne` artinya "apakah bit
  terendah menyala", bukan "pakai lagi `cmp` yang tadi". Mengabaikan flag
  yang ditulis `and`, `shr`, atau `sub` akan menghasilkan kondisi yang
  kelihatan masuk akal tapi salah.
- **Dead store dibersihkan di akhir** oleh pass yang sengaja dibuat
  konservatif. Sebuah `x = <ekspresi>;` hanya dihapus kalau `x` terbukti
  ditimpa sebelum dibaca lagi di sepanjang jalur lurus. Pemindaian berhenti
  di setiap kurung kurawal, label, atau lompatan, dan sisi kanan yang
  mengandung pemanggilan fungsi tidak pernah disentuh. Pass ini merapikan
  penulisan scratch yang tersingkap oleh materialisasi, misalnya
  `xor eax, eax` yang GCC pasang sebelum sebuah call.
- **Argumen fungsi dipulihkan lewat pemindaian liveness kecil**
  (`_FuncCtx.infer_arity`). Untuk panggilan ke fungsi yang terdefinisi di
  binary yang sama, calleenya di-disassemble sekali, lalu dicek register
  argumen System V mana saja (`rdi, rsi, rdx, rcx, r8, r9`, berurutan) yang
  *dibaca sebelum ditulis*. Jumlahnya (tanpa lubang di tengah) jadi tebakan
  arity, dan nilai yang saat itu diketahui di register tersebut jadi daftar
  argumen yang dicetak. Data baca/tulis diambil dari `regs_access()` milik
  Capstone supaya operand **implisit** ikut terhitung (`cqo` dan `idiv`
  menulis `rdx` tanpa menyebutnya, kalau itu terlewat maka akan muncul
  argumen ketiga hantu). Idiom `xor r, r` dikecualikan dari "pembacaan", dan
  sebuah `call` menandai semua register caller-saved sebagai sudah ditulis
  alih-alih menghentikan pemindaian. Kalau pemindaian dihentikan di `call`
  atau `ret` pertama, argumen fungsi yang diawali tes early-exit akan
  terlewat, dan bentuk itu justru normal di `-O2` dan `-O3`.
- **Register nilai balik** mengikuti ABI: `rax` untuk integer dan pointer,
  `xmm0` untuk `float` dan `double`. Yang dipakai ditentukan dari mana yang
  terakhir didefinisikan, karena fungsi yang mengembalikan `double` tetap
  mengaduk-aduk `rax` untuk urusan pointer.
- **Hasil call tidak pernah dilipat** karena call punya efek samping. Ia
  dicetak sebagai `auto tN = callee(args);`, lalu `tN` yang mensubstitusi
  setiap pembacaan `rax` berikutnya, sama seperti register lain.

Semua nama register disatukan dulu ke "keluarga" oleh `core/regs.py`, jadi
`eax`, `ax`, dan `al` semuanya dianggap menulis ke keluarga `rax`. Register
byte-tinggi (`ah`, `bh`, `ch`, `dh`) sengaja **tidak** dipetakan ke induknya,
karena mereka mengalias bit 8 sampai 15, bukan byte terendah. Kalau dipaksa
dipetakan, nilai `rax` yang dilacak akan rusak diam-diam.

### 6. Pemulihan switch dan jump table

GCC `-O1` dan `-O2` mengubah `switch` dengan rentang case yang rapat menjadi
lompatan tak langsung yang position-independent:

```asm
cmp   edi, 6            ; pengecekan batas
ja    <default>
lea   rdx, [rip+off]    ; rdx = alamat basis tabel
movsxd rax, [rdx+rdi*4] ; rax = tabel[case], delta 32-bit bertanda
add   rax, rdx          ; rax = basis + delta = alamat case
notrack jmp rax
```

`Decompiler._detect_switches` mencocokkan bentuk ini secara persis. Ia
berjalan mundur dari `jmp` tak langsung untuk menemukan `add`, lalu instruksi
muat `movsxd`/`mov`, lalu `lea`. Setelah itu ia melihat blok predecessor
untuk mencari `cmp` batas beserta lompatan bersyaratnya, yang memberi jumlah
case dan alamat default. Tabelnya dibaca langsung dari byte `.rodata` yang
sudah dimuat, `N+1` entri 32-bit bertanda, lalu hasilnya diemisikan sebagai
`switch (a1) { case 0: goto L_..; ... }` dengan label di badan tiap case.

Menariknya, penemuan basic block tidak perlu diubah sama sekali untuk ini.
GCC selalu menutup tiap case dengan `ret` atau `jmp`, dan aturan "instruksi
setelah `ret` adalah leader" sudah otomatis membuat satu blok terpisah per
case. Jadi pemulihan jump table hanya perlu **menambahkan edge yang hilang**,
yang memang tidak bisa diekspresikan oleh lompatan tak langsung.

Hanya bentuk kanonik ini yang dikenali. Bentuk lain (switch jarang yang
diturunkan jadi rantai `if`/`else if`, atau varian tabel lain) akan jatuh ke
penanganan indirect jump generik, yang aman (tidak crash) tapi tidak lengkap
untuk fungsi tersebut.

## Strategi implementasi

Bagian ini menjelaskan alasan di balik pilihan desain, termasuk hal-hal yang
sempat dipertimbangkan lalu ditolak.

### Capstone hanya untuk decoding, sisanya ditulis sendiri

Menulis decoder x86-64 sendiri sempat dipertimbangkan, lalu ditolak. Bahkan
dibatasi ke `-O1` saja, output GCC sudah memakai hampir seluruh set instruksi
integer general-purpose plus cukup banyak SSE skalar dan packed. Decoder yang
salah sedikit saja akan merusak semua tahap di belakangnya tanpa suara.
Memakai decoder matang, lalu menghabiskan waktu implementasi di bagian yang
benar-benar menarik dari sebuah decompiler (pemulihan CFG, structuring,
rekonstruksi ekspresi) adalah pertukaran yang lebih tepat untuk tugas
"membuat decompiler" dibanding "membuat parser byte".

### Ekspresi berbasis string, bukan AST bertipe

Decompiler buku teks membangun representasi antara yang bertipe plus AST
ekspresi lengkap dengan pretty-printer. Mengingat standar yang diminta soal
(tidak harus identik, cukup merepresentasikan control flow dan operasi utama
secara wajar), desain yang lebih ringan dipilih: ekspresi adalah string
Python biasa yang dirakit dari bawah ke atas dengan tabel simbol
register/slot stack. Pendekatan ini mencapai standar tersebut dengan kode
jauh lebih sedikit dan jauh lebih mudah dijaga kebenarannya, dengan
konsekuensi tidak bisa melakukan inferensi tipe sungguhan (semuanya jatuh ke
`long`, `int`, atau `auto`).

### Structuring berbasis dominator, bukan algoritma bebas-goto penuh

`-O1` sampai `-O3` tanpa obfuscation konsisten menghasilkan CFG yang
*reducible*, karena tidak ada `goto` tulisan tangan di sumbernya. Karena itu
structuring rekursif berbasis dominance sudah cukup untuk mayoritas bentuk,
dan ukurannya cuma sebagian kecil dari structurer control-flow yang benar
benar general seperti Relooper atau interval analysis penuh. Fallback
`goto` berlabel sengaja ada supaya bentuk langka yang tidak tertangani
dengan mulus tetap turun ke "benar tapi kurang cantik", bukan ke "salah" atau
"crash".

### Copy propagation berpagar uji multi-definisi, bukan SSA penuh

Konstruksi SSA sungguhan dengan phi node akan memodelkan setiap merge secara
presisi, tapi itu proyek tersendiri. Jalan tengah yang dipilih memberi
jaminan *kebenaran* yang sama dengan biaya jauh lebih murah: lipat register ke
dalam ekspresi hanya kalau ia punya satu titik definisi dan tidak dibawa
lintas iterasi loop, selain itu turunkan jadi variabel lokal biasa yang
ditulis oleh setiap definisi. Variabel yang ditugasi di kedua lengan cabang
*adalah* phi node-nya, karena semantik assignment C sendiri yang melakukan
merge. Hasilnya tetap benar tanpa mesin SSA, hanya lebih bertele-tele di
titik-titik itu dibanding decompiler berbasis SSA.

### PySide6/Qt untuk GUI

Widget native, ada scene graph 2D sungguhan (`QGraphicsView` dan
`QGraphicsScene`) untuk graph yang bisa di-zoom tanpa perlu menarik
dependensi penggambar graph eksternal, dan cuma satu dependensi untuk seluruh
kebutuhan antarmuka.

### Layout graph ditulis sendiri

Untuk tampilan graph ala IDA, opsi memakai Graphviz sempat ada, tapi itu
menambah dependensi biner eksternal hanya demi satu tab. Layout berlapis gaya
Sugiyama (pemutusan siklus, layering, pengurutan barycenter, penempatan
koordinat, routing ortogonal) cukup sederhana untuk ditulis sendiri dalam
satu file bebas-Qt, dan hasilnya bisa disetel supaya benar-benar mirip IDA,
sesuatu yang sulit dicapai kalau menyerahkan tata letak ke pustaka luar.

### Keystone plus penyisipan byte langsung untuk patching

Alih-alih mencoba me-relink atau menggeser sisa file, patch ditulis langsung
di tempat. Ini persis cara kerja fitur "patch bytes" di IDA dan Ghidra,
sederhana untuk dinalar, dan menjaga alamat semua fungsi lain tetap stabil.
Konsekuensinya, instruksi yang membesar ditolak, dan itu memang batas yang
diterima secara umum untuk patching in-place.

## Panduan build dan menjalankan

### Kebutuhan

- Python 3.11 ke atas (dikembangkan dan diuji di 3.13, Windows).
- Toolchain C++ hanya diperlukan untuk **membuat** binary uji. Decompiler-nya
  sendiri cuma butuh Python. Di Windows, pakai `g++` dari WSL atau Linux,
  karena `g++` MinGW menghasilkan binary PE, bukan ELF.

```bash
pip install -r requirements.txt
```

Isi `requirements.txt`:

```
PySide6>=6.11             # GUI
capstone>=5.0             # decoder instruksi
pyelftools>=0.31          # parsing section dan simbol ELF
lief>=0.15,<1.1           # tersedia untuk inspeksi ELF tingkat rendah
keystone-engine>=0.9.2    # assembler, dipakai fitur live patching
networkx>=3.0             # dominator, post-dominator, call graph
```

`c++filt` (bagian dari GNU binutils) dipakai kalau tersedia di `PATH` untuk
mendemangle nama simbol C++. Kalau tidak ada, nama mangled ditampilkan apa
adanya dan semua fitur lain tetap jalan.

### Menjalankan GUI

```bash
python -m decompiler.main                 # lalu File -> Open Binary...
python -m decompiler.main path/ke/binary  # langsung membuka binary
```

### Membuat binary uji

```bash
g++ program_anda.cpp -O1 -fno-inline -fno-omit-frame-pointer -no-pie -o program_anda
python -m decompiler.main program_anda
```

## Cara memakai GUI

- **Panel kiri** berisi semua simbol `FUNC` di binary, terurut alamat, dengan
  kode startup library atau CRT ditandai `[lib]`. Kotak pencarian di atasnya
  memfilter daftar secara langsung berdasarkan substring.
- **Tab Pseudo-C++** menampilkan fungsi hasil rekonstruksi. Klik ganda pada
  ekspresi pemanggilan (`auto t1 = factorial(6);`) untuk melompat ke
  rekonstruksi fungsi itu. Mengklik sebuah baris juga menyorot baris
  disassembly yang bersesuaian.
- **Tab Disassembly** menampilkan alamat, byte opcode, mnemonic, dan operand
  untuk setiap instruksi di fungsi terpilih. Target `call` dan `jmp`
  di-resolve dan ditampilkan sebagai komentar di belakang. Klik ganda pada
  baris seperti itu akan melompat ke fungsi tujuannya. Klik kanan baris mana
  pun untuk **Patch instruction...**.
- **Tab Call Graph** adalah jendela graph bergaya IDA dengan tiga mode: call
  graph seluruh binary, call graph satu fungsi, dan flow chart basic block.
  Mengklik sebuah node di graph keseluruhan langsung membuka call graph milik
  fungsi itu, persis seperti menelusuri graph di IDA. Lengkap dengan zoom,
  pan, minimap "Graph overview", dan tombol kembali. Detailnya ada di
  [Fitur bonus](#fitur-bonus).

## Fitur bonus

### Call graph (2 poin)

Tab graph dibuat meniru jendela graph IDA, dan menyediakan tiga graph yang
juga disediakan IDA. Ketiganya bisa dipilih lewat combo box di toolbar, tapi
cara pakai yang paling alami adalah menelusurinya: klik satu node di call
graph keseluruhan, dan program membuka call graph milik fungsi itu.

**Call graph (seluruh binary).** Satu kotak per fungsi.
`core/callgraph.py` membangun `networkx.DiGraph` untuk seluruh binary dengan
cara menyusuri hasil disassembly setiap fungsi:

- setiap `call` dengan operand immediate di-resolve jadi salah satu dari
  fungsi lain di binary, impor PLT/libc, atau node eksternal `sub_xxx`,
- `call` dengan operand register atau memori tidak bisa di-resolve secara
  statis, jadi dicatat sebagai edge `<indirect>` (function pointer atau
  panggilan vtable),
- setiap blok yang punya `tail_call_target` menghasilkan edge tail call,
  sehingga `jmp factorial` hasil optimasi tetap terlihat sebagai pemanggilan.

Kotak diberi warna hijau untuk fungsi user, kuning untuk impor atau simbol
eksternal, dan abu-abu untuk kode CRT atau library. Tiap kotak memuat alamat
serta jumlah pemanggil dan pemanggilan keluar.

**Call graph (fungsi terpilih).** Inilah yang dibuka ketika sebuah node
diklik di graph keseluruhan, setara dengan membuka xrefs chart sebuah fungsi
di IDA. Isinya lingkungan panggilan fungsi tersebut: pemanggilnya di atas,
yang dipanggilnya di bawah, dengan fungsi yang bersangkutan di tengah dan
disorot. Kotak spin **Depth** di toolbar mengatur seberapa dalam penelusuran
dilakukan ke kedua arah (1 sampai 6 tingkat, standarnya 1). Semua edge di
antara node yang terpilih ikut digambar, jadi hubungan antar tetangga juga
terlihat, bukan cuma yang menyentuh fungsi pusat.

Karena node di graph ini juga bisa diklik, penelusuran bisa dilanjutkan terus
dari satu fungsi ke fungsi berikutnya. Tombol **< Whole binary** atau tombol
`Esc` mengembalikan tampilan ke call graph seluruh binary.

**Flow chart (fungsi terpilih).** Ini graph yang ada di screenshot soal.
Setiap kotak memuat disassembly asli blok itu dalam kolom alamat, mnemonic,
dan operand. Operand percabangan disimbolkan seperti di IDA (`jle loc_1448`,
`call factorial`), dan warna edge memakai konvensi IDA:

| Warna | Arti |
|---|---|
| Hijau | cabang bersyarat yang diambil |
| Merah | fallthrough yang tidak diambil |
| Biru | lompatan tak bersyarat atau fallthrough biasa |
| Oranye putus-putus | tail call keluar dari fungsi |

Ketiganya digambar dengan item `QGraphicsView` dan `QGraphicsScene` biasa,
tanpa dependensi penggambar graph eksternal. `gui/graph_layout.py` berisi
layout berlapis gaya Sugiyama yang ditulis dari nol: pemutusan siklus dengan
DFS (back edge dirutekan memutar di samping, seperti di IDA), layering
longest-path, penyisipan dummy node untuk edge panjang plus sapuan barycenter
untuk menekan persilangan garis, satu pass median/prioritas untuk koordinat
x, dan routing edge ortogonal dengan titik sambung yang menyebar di tepi
kotak. Subgraph yang terputus di-layout sendiri-sendiri lalu dikemas
berbaris, supaya kode startup CRT tidak melebarkan seluruh kanvas.

Interaksinya juga mengikuti IDA: zoom roda mouse yang berpusat di kursor, pan
dengan klik-tahan-geser, tombol `+`, `-`, `0`, dan `F` (fit) beserta tombol
toolbar yang setara, minimap **Graph overview** di pojok yang bisa diklik
atau digeser untuk berpindah cepat di graph besar, dan tooltip berisi nama
mangled lengkap.

Aturan navigasinya:

| Aksi | Hasil |
|---|---|
| Klik satu node di call graph | membuka call graph milik fungsi itu |
| Klik ganda satu node | membuka flow chart fungsi itu |
| Klik ganda blok flow chart yang berisi `call` | melompat ke fungsi yang dipanggil |
| `Esc` atau tombol **< Whole binary** | kembali ke call graph seluruh binary |

Apa pun aksinya, seluruh GUI ikut berpindah: pilihan di daftar fungsi, tab
Pseudo-C++, dan tab Disassembly semuanya menunjuk ke fungsi yang sama.
Fungsi atau blok entry yang sedang aktif disorot oranye.

Satu detail kecil yang penting untuk kenyamanan: klik dideteksi di level view
saat tombol mouse dilepas, dan hanya dianggap klik kalau kursor bergerak
kurang dari beberapa piksel. Kalau tidak begitu, menggeser kanvas yang
kebetulan dimulai di atas sebuah node akan langsung melompat ke fungsi lain
di tengah gerakan pan.

Demi performa, layout hanya dihitung saat tab graph terlihat. Memilih fungsi
lain ketika call graph seluruh binary sudah tampil hanya memindahkan sorotan,
bukan menghitung ulang seluruh tata letak.

### Binary teroptimasi (`-O2`/`-O3`) dan PIE (5 poin)

**PIE ditangani dengan cara tidak menanganinya secara khusus sama sekali**,
dan itu memang disengaja. Seperti dijelaskan di bagian pemuatan ELF, semua
komponen bekerja di ruang alamat link-time atau relatif-file, sehingga alamat
kecil milik binary PIE (`0x1300` alih-alih `0x401300`) langsung jalan tanpa
perubahan apa pun. Yang benar-benar dibutuhkan adalah resolusi RIP-relative
yang memang sudah eksak, yaitu `insn.addr + insn.size + disp`, dipakai baik
untuk menemukan alamat tabel switch maupun untuk membaca literal string.
`.plt.sec` (yang dipakai binary PIE modern) juga sudah didahulukan saat
membangun peta PLT.

Yang memang butuh penanganan khusus justru datang dari optimasinya:

| Pola khas `-O2`/`-O3` | Cara penanganan |
|---|---|
| `call f; ret` berubah jadi `jmp f` (tail call) | dikenali di `cfg.py` sebagai `tail_call_target`, dirender `return f(...)`, dan tetap muncul sebagai edge di call graph |
| register dipakai ulang secara agresif | materialisasi keluarga register multi-definisi, lalu dibersihkan pass dead store |
| argumen dibaca setelah tes early-exit atau setelah `call` | pemodelan register caller-saved di `infer_arity` supaya pemindaian aman melewati `call` |
| `cmov` dan SSE skalar maupun packed (`movdqu`, `paddd`, `psrldq`) | punya case penerjemah tersendiri, termasuk notasi `simd_+` dan `simd_-` untuk operasi integer packed supaya reduksi tervektorisasi tetap kelihatan alirannya |
| jump table yang lebih rapat | pemulihan switch mencocokkan pola, jadi tidak peduli level optimasi yang menghasilkannya |
| flag disetel instruksi aritmetika, bukan oleh `cmp` | `_set_flags_from` menyimpan hasil instruksi itu sebagai pending comparison |
| blok padding atau `nop` yatim tanpa predecessor | dianggap root terpisah oleh layout graph, tidak menyebabkan error |

Diverifikasi terhadap build `-O2 -no-pie` dan `-O3` PIE
(`g++ ... -O3 -fno-inline -fno-omit-frame-pointer -o zeta`, yaitu perintah
bonus persis dari soal) untuk semua program sampel. Hasilnya ada di
[Test case dan hasilnya](#test-case-dan-hasilnya).

### Live binary patching (3 poin)

`core/patcher.py` merakit teks assembly yang diedit pengguna memakai Keystone
pada alamat instruksi yang bersangkutan. Alamat ini penting karena
memengaruhi encoding untuk operand relatif.

Alurnya:

1. Kalau hasil rakitan **muat** di panjang byte instruksi asli, patch
   diterapkan di tempat.
2. Kalau hasilnya **lebih pendek**, sisanya diisi `nop` (`0x90`).
3. Kalau hasilnya **lebih panjang**, patch ditolak dengan penjelasan.
   Menumbuhkan instruksi di tempat berarti menggeser semua instruksi
   berikutnya beserta relokasinya, dan itu di luar cakupan tool ini. Batasan
   yang sama juga berlaku di fitur "patch bytes" milik IDA dan Ghidra.
4. Alamat tujuan harus berada di section yang punya isi file. Section seperti
   `.bss` ditolak, karena `sh_offset`-nya tidak menunjuk data sungguhan dan
   menulis ke sana justru akan merusak bagian lain dari file.

Byte hasil patch ditulis ke **dua tempat**: ke `Section.data` di dalam
`ElfImage` yang ada di memori, dan ke offset file yang tepat
(`sh_offset + (addr - sh_addr)`) di disk. Jadi ELF di disk benar-benar
berubah, bukan cuma tampilan di GUI. Karena semua view membaca ulang dari
`ElfImage`, tab Pseudo-C++, Disassembly, dan Call Graph langsung mencerminkan
perubahan. Call graph dibangun ulang penuh setiap kali patch diterapkan,
sehingga mem-patch target sebuah `call` akan memindahkan edge-nya saat itu
juga.

Setiap patch dicatat sebagai `PatchRecord` (alamat, byte lama, byte baru,
teks assembly) di `Patcher.history` sebagai jejak audit.

Cara mengaksesnya: dari tab Disassembly, klik kanan baris mana pun, pilih
**Patch instruction...**, edit teksnya dalam sintaks Intel, lalu tekan OK.

## Test case dan hasilnya

Tiga program C++ ditulis tangan, lalu dikompilasi dalam enam konfigurasi
berbeda dan didekompilasi. Output lengkap untuk semuanya ada di
`tests/output/*.txt`, dihasilkan langsung oleh perintah di bawah, bukan hasil
suntingan tangan.

Dari keenam binary tersebut, **seluruh 84 fungsi berhasil didekompilasi tanpa
error**, setiap `goto` yang diemisikan punya label pasangannya, setiap baris
sumber bisa dipetakan balik ke alamat instruksi sungguhan, dan tidak ada satu
pun fungsi user yang membocorkan nama register mesin mentah.

| Sumber | Konfigurasi | Catatan |
|---|---|---|
| `tests/samples/zeta.cpp` | `-O1 -fno-inline -fno-omit-frame-pointer -no-pie` | konfigurasi wajib dari soal |
| `tests/samples/zeta.cpp` | `-O2 -fno-inline -fno-omit-frame-pointer -no-pie` | bonus: teroptimasi |
| `tests/samples/zeta.cpp` | `-O3 -fno-inline -fno-omit-frame-pointer` (PIE) | bonus: teroptimasi **dan** PIE, perintah persis dari soal |
| `tests/samples/theta.cpp` | `-O1 ... -no-pie` | switch, method struct, gcd, hitung bit, panjang C-string |
| `tests/samples/sigma.cpp` | `-O1 ... -no-pie` | uji berat: loop bersarang, do/while, argumen lebih dari 6, floating point, unsigned, `&&` dan `\|\|` |
| `tests/samples/sigma.cpp` | `-O3 -fno-inline -fno-omit-frame-pointer` (PIE) | uji berat yang sama, teroptimasi plus PIE |

Isi tiap program:

- `zeta.cpp` mencakup fungsi daun (`add`), loop pencacah (`factorial`),
  rekursi (`fib`), indexing pointer dan array (`sum_array`), rantai
  if/else-if/else yang diturunkan jadi `setcc` tanpa cabang (`classify`), dan
  `main` yang menjalankan rantai `std::cout` (pengenalan panggilan PLT/libc
  dan pemulihan literal string dari `.rodata`).
- `theta.cpp` menambahkan `switch` (pemulihan jump table), member function
  sebuah struct, GCD berbasis `while`, loop penghitung bit, dan perhitungan
  panjang C-string secara manual (aritmetika pointer).
- `sigma.cpp` adalah yang paling menyiksa, ditulis khusus untuk mematahkan
  decompiler: loop bersarang, `do/while` dengan `return` di tengah (loop
  dengan banyak exit), fungsi berargumen delapan (argumen lewat stack),
  akumulator `double` (register xmm dan jalur balik `xmm0`), aritmetika
  unsigned dengan modulo yang dioptimasi jadi perkalian, serta `&&` dan `||`
  yang short-circuit.

Cara mereproduksi:

```bash
g++ tests/samples/zeta.cpp  -O1 -fno-inline -fno-omit-frame-pointer -no-pie -o tests/samples/zeta
g++ tests/samples/zeta.cpp  -O2 -fno-inline -fno-omit-frame-pointer -no-pie -o tests/samples/zeta_o2
g++ tests/samples/zeta.cpp  -O3 -fno-inline -fno-omit-frame-pointer         -o tests/samples/zeta_o3_pie
g++ tests/samples/theta.cpp -O1 -fno-inline -fno-omit-frame-pointer -no-pie -o tests/samples/theta
g++ tests/samples/sigma.cpp -O1 -fno-inline -fno-omit-frame-pointer -no-pie -o tests/samples/sigma
g++ tests/samples/sigma.cpp -O3 -fno-inline -fno-omit-frame-pointer         -o tests/samples/sigma_o3_pie

python -m decompiler.main tests/samples/zeta        # atau binary lain
```

### Hasil: `find_first`, do/while dengan banyak exit (`-O1`)

Sumber asli:

```cpp
int find_first(int* arr, int len, int needle) {
    int i = 0;
    do {
        if (arr[i] == needle) { return i; }
        i++;
    } while (i < len);
    return -1;
}
```

Hasil dekompilasi:

```cpp
find_first(long a1, long a2, long a3) {
    int r_rax;

    r_rax = 0;
    while (true) {
        if (a1[r_rax] == a3) break;
        r_rax = (r_rax + 1);
        if (!(a2 > r_rax)) { goto L_401242; }
    }
L_401247:
    return r_rax;
L_401242:
    r_rax = 0xffffffff;
    goto L_401247;
}
```

Kedua jalur keluar terjaga: kasus ketemu mengembalikan indeks, kasus habis
jatuh ke `L_401242` dan mengembalikan `-1`.

### Hasil: `average`, floating point (`-O1`)

Sumber asli:

```cpp
double average(double* xs, int n) {
    double sum = 0.0;
    for (int i = 0; i < n; i++) { sum += xs[i]; }
    return sum / (double)n;
}
```

Hasil dekompilasi:

```cpp
average(long a1, long a2) {
    double r_xmm0;
    long r_rax;

    if (a2 <= 0) {
        r_xmm0 = 0;
    } else {
        r_rax = a1;
        r_xmm0 = 0;
        while (true) {
            r_xmm0 = (r_xmm0 + *(double*)(r_rax));
            r_rax = (r_rax + 8);
            if (!(r_rax != (a1 + a2*8))) break;
        }
    }
    r_xmm0 = (r_xmm0 / (double)(a2));
    return r_xmm0;
}
```

Akumulatornya benar dipulihkan di `xmm0` dengan tipe `double`, bukan `long`,
dan fungsi mengembalikan `xmm0`, bukan `rax` yang saat itu juga sedang
dipakai sebagai kursor loop.

### Hasil: `many`, argumen lewat stack (`-O1`)

Sumber asli:

```cpp
int many(int a, int b, int c, int d, int e, int f, int g, int h);
```

Hasil dekompilasi:

```cpp
many(long a1, long a2, long a3, long a4, long a5, long a6, int arg_10, int arg_18) {
    return (((((((a1 + a2*2) + (a3 + a3*2)) + a4*4) + (a5 + a5*4))
             + (a6 + a6*2)*2) + ((arg_10*8) - arg_10)) + arg_18*8);
}
```

Enam argumen pertama datang dari register, argumen ke-7 dan ke-8 dari stack.
Strength reduction milik GCC terlihat jelas dan benar: `(a3 + a3*2)` adalah
`c*3`, dan `((arg_10*8) - arg_10)` adalah `g*7`.

### Hasil: `factorial` (`-O1`, non-PIE)

Sumber asli:

```cpp
int factorial(int n) {
    int result = 1;
    for (int i = 2; i <= n; i++) {
        result *= i;
    }
    return result;
}
```

Hasil dekompilasi:

```cpp
factorial(long a1) {
    int r_rdx;
    int r_rax;

    if (a1 <= 1) {
        r_rdx = 1;
    } else {
        r_rax = 2;
        r_rdx = 1;
        while (true) {
            r_rdx = (r_rdx * r_rax);
            r_rax = (r_rax + 1);
            if (!(r_rax != (a1 + 1))) break;
        }
    }
    r_rax = r_rdx;
    return r_rax;
}
```

`r_rdx` adalah akumulator `result` yang berhasil dipulihkan, dan `r_rax`
adalah `i`. Loop `for` muncul sebagai `while(true) { ...; if(!cond) break; }`
karena memang itu bentuk literal loop "rotated" hasil `-O1` GCC, di mana
tesnya secara fisik ada di bawah. Ini persis standar "tidak harus identik,
cukup merepresentasikan control flow dan operasi utama secara wajar" dari
soal. Perhatikan juga bahwa `r_rdx` ditugasi di **kedua** lengan `if` lalu
dibaca setelah merge. Itulah phi node-nya, yang di sini diekspresikan sebagai
penugasan variabel biasa.

### Hasil: `day_name_len`, pemulihan switch dan jump table (`-O1`)

Sumber asli:

```cpp
switch (day) {
    case 0: return 6;  case 1: return 6;  case 2: return 7;
    case 3: return 9;  case 4: return 8;  case 5: return 6;
    case 6: return 8;  default: return -1;
}
```

Hasil dekompilasi (`tests/output/theta_decompiled.txt`):

```cpp
day_name_len(long a1) {
    int r_rax;

    if (a1 > 6) {
    L_4011ea:
        r_rax = 0xffffffff;
        return r_rax;
    } else {
        switch (a1) {
            case 0: goto L_4011d2;
            case 1: goto L_4011d2;
            case 2: goto L_4011f0;
            case 3: goto L_4011d8;
            case 4: goto L_4011de;
            case 5: goto L_4011d2;
            case 6: goto L_4011e4;
            default: goto L_4011ea;
        }
    L_4011d2:
        r_rax = 6;
    ...
    L_4011f0:
        r_rax = 7;
        return r_rax;
    }
}
```

Setiap nilai case memetakan ke nilai balik yang benar. Ini diverifikasi
terhadap byte jump table asli yang dibaca dari `.rodata`, bukan ditebak.

### Hasil: `classify`, if/else-if/else tanpa cabang (`-O1`)

Sumber asli:

```cpp
int classify(int x) {
    if (x < 0) return -1;
    else if (x == 0) return 0;
    else return 1;
}
```

GCC mengompilasi ini tanpa cabang sungguhan (`test` plus `setne`). Fungsi ini
sengaja dimasukkan untuk menguji pemulihan kondisi berbasis `cmovcc` dan
`setcc`, bukan percabangan biasa. Bentuk `-O2` dan `-O3`, di mana GCC memakai
`cmovs` eksplisit, runtuh menjadi satu rantai ternary:

```cpp
classify(long a1) {
    return (a1 < 0 ? 0xffffffff : (a1 != 0 ? 1 : 0));
}
```

Di `-O1`, GCC justru menyetel `eax = -1` di awal lalu menimpanya secara
kondisional, dan itu juga terpulihkan dengan setia:

```cpp
classify(long a1) {
    int r_rax;

    r_rax = 0xffffffff;
    if (!(a1 < 0)) {
        r_rax = (a1 != 0 ? 1 : 0);
    }
    return r_rax;
}
```

### Membandingkan dengan program aslinya

```
$ ./zeta
sum=12 fact=720 fib=55 total=15
classify(-3)=-1
$ python -m decompiler.main zeta   # bandingkan dengan tests/output/zeta_decompiled.txt
```

Rekonstruksi `main` memperlihatkan setiap argumen ke setiap pemanggilan
`add`, `factorial`, `fib`, `sum_array`, dan `classify` cocok dengan literal
di kode sumbernya, dan setiap rantai `std::cout <<` dikenali sampai ke string
literal yang dicetak (dipulihkan dari `.rodata`), contohnya:

```cpp
auto t5 = std::operator<< <std::char_traits<char> >(&data_404040, "sum=");
auto t6 = std::basic_ostream<char, std::char_traits<char> >::operator<<(t5, t1);
```

### Uji menyeluruh seluruh fungsi

Selain output dekompilasi, semua jalur diuji untuk **setiap fungsi di setiap
binary** yang ada di `tests/samples/` (9 binary, 123 fungsi):

| Yang diuji | Hasil |
|---|---|
| Dekompilasi ke pseudo-C++ | 123/123 berhasil, tanpa `goto` yang labelnya hilang |
| Flow chart basic block | 123/123 berhasil |
| Call graph per fungsi, kedalaman 1, 2, dan 3 | 123/123 berhasil di ketiga kedalaman |
| Call graph seluruh binary | 9/9 berhasil, 5 sampai 82 milidetik per binary |

Total kegagalan: nol.

Navigasi GUI-nya juga diuji dengan input mouse dan keyboard sintetis: klik
node di graph keseluruhan harus membuka call graph fungsi itu, klik ganda
harus membuka flow chart-nya, `Esc` dan tombol kembali harus balik ke graph
keseluruhan, kotak Depth harus membangun ulang graph, dan yang paling mudah
salah, menggeser kanvas yang dimulai di atas sebuah node **tidak** boleh
dianggap klik. Keenam belas pemeriksaan itu lolos semua.

## Batasan yang diketahui

Bagian ini ditulis terbuka, bukan disembunyikan.

- **Belum ada SSA sungguhan, phi node didekati dengan variabel bersama.**
  Register multi-definisi dan yang dibawa lintas iterasi menjadi variabel
  lokal biasa yang ditulis oleh semua definisinya. Merge-nya *benar* karena
  semantik assignment C yang menanganinya, tapi hasilnya lebih bertele-tele
  dibanding decompiler berbasis SSA: `r_rax` dan `r_rdx` muncul di tempat
  manusia akan menulis satu variabel bernama, dan tidak ada usaha memberi
  nama bermakna atau menggabungkan salinan.
- **Tidak ada inferensi tipe.** Setiap slot stack jatuh ke tipe integer
  sesuai lebarnya (`int` atau `long`), register SSE ke `double`, dan hasil
  call ke `auto`. Tidak ada usaha memulihkan layout `struct`, `class`, atau
  isi container STL. Indexing array (`a1[r_rax]`) disimpulkan dari scale mode
  pengalamatan, jadi ukuran elemen yang tidak terwakili scale akan dirender
  sebagai aritmetika pointer eksplisit.
- **Loop bersarang yang berbagi struktur exit jatuh ke `goto`.** Loop
  bersarang dua tingkat yang exit dalam dan luarnya saling menyilang (lihat
  `matrix_trace` di `tests/output/sigma_decompiled.txt`) diemisikan dengan
  `goto` berlabel, bukan bersarang rapi. Semua operasi dan aliran datanya ada
  dan benar, tapi bacaannya lebih mirip assembly yang dialihbahasakan ke C
  dibanding `for` aslinya. Structurer berbasis interval analysis akan
  memperbaiki ini.
- **Perkalian widening belum dimodelkan.** Pembagian dan modulo oleh
  konstanta yang dioptimasi GCC memakai separuh atas hasil perkalian 64-bit
  (`imul` plus `shr 0x20`). Semantik separuh atas itu belum dilacak, jadi
  `% 1000003u` di `hash_str` muncul sebagai rangkaian angka ajaibnya, bukan
  sebagai operasi modulo.
- **Pemulihan switch hanya mencocokkan satu bentuk kanonik.** Hanya dispatch
  gaya PIC milik GCC (`lea` + `movsxd` + `add` + `jmp`) yang dikenali. Switch
  jarang yang diturunkan jadi rantai `if`/`else if`, atau tabel berbentuk
  lain, jatuh ke jalur indirect jump generik dan dirender apa adanya sebagai
  jalan buntu, bukan ditebak-tebak.
- **Reduksi SSE packed hasil auto-vectorization `-O3` baru sebagian
  dimodelkan.** `movdqa`, `movdqu`, dan `pxor` sudah ditangani. `paddd` dan
  `psubd` dirender dengan notasi `simd_+` dan `simd_-`, yang bukan C
  sungguhan tapi jujur menggambarkan data mana mengalir ke mana. Beberapa
  instruksi shuffle dan shift packed (`psrldq` dan kawan-kawan) sengaja
  ditinggalkan sebagai komentar `/* mnemonic operand (unhandled) */` supaya
  terlihat, bukan dibuang diam-diam. Contohnya ada di `sum_array` pada
  `tests/output/zeta_o3_pie_decompiled.txt`.
- **Patching hanya bersifat in-place.** Patch yang merakit jadi lebih banyak
  byte dari instruksi yang digantikan langsung ditolak, tanpa mencoba
  relokasi atau penggeseran.
- **Layout graph di GUI** adalah layout berlapis gaya Sugiyama tulisan
  sendiri dengan pengurangan persilangan barycenter. Cukup untuk ukuran
  binary yang jadi target tool ini, tapi bukan mesin layout kelas produksi:
  belum ada penempatan koordinat Brandes-Kopf dan belum ada penghilangan
  tumpang tindih edge ortogonal. Jadi call graph penuh dari binary yang
  sangat besar akan tetap terlihat padat. Manfaatkan minimap dan mode flow
  chart untuk kasus itu.

## Struktur proyek

```
decompiler/
  main.py                    entry point: `python -m decompiler.main [binary]`
  core/
    elf_loader.py            parsing ELF (pyelftools), section, simbol, peta PLT, demangling
    disassembler.py          pembungkus Capstone (decode saja)
    regs.py                  normalisasi keluarga dan ukuran register x86-64, tabel ABI
    cfg.py                   pembentukan basic block CFG berbasis leader
    callgraph.py             call graph seluruh binary (networkx)
    decompiler.py            structuring, terjemahan ekspresi, pemulihan switch, keluaran pseudo-C++
    patcher.py               patching instruksi secara langsung dengan Keystone
  gui/
    main_window.py           daftar dan pencarian fungsi, tab, perkabelan antar view
    code_view.py             tampilan teks pseudo-C++, klik untuk navigasi
    disasm_view.py           tabel disassembly, klik untuk navigasi, menu konteks patch
    callgraph_view.py        graph ala IDA: call graph binary, call graph per fungsi, flow chart
    graph_layout.py          layout graph berlapis dan routing edge ortogonal (tanpa Qt)
    patch_dialog.py          dialog input untuk live patching
tests/
  samples/                   zeta.cpp, theta.cpp, sigma.cpp beserta binary hasil kompilasinya
  output/                    hasil dekompilasi untuk tiap sampel dan konfigurasi
requirements.txt
```
