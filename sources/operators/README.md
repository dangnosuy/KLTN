# Operator Pool — `sources/operators/`

Bộ toán tử biến đổi chương trình (program transformation operators) dùng cho
đánh giá độ bền vững của hệ phát hiện mã độc. Đây là **không gian tìm kiếm**
dùng chung cho toàn bộ thực nghiệm: GA, Random, Heuristic, Bandit, Hybrid,
Single-Agent LLM và Proposed đều thao tác trên cùng một pool, cùng một build
recipe, cùng một bộ 35 mẫu.

---

## 1. Nguyên tắc thiết kế

1. **Một cửa duy nhất.** Mọi thay đổi — dù do GA hay do LLM sinh ra — đều đi
   qua `core.edit.apply_edit()`. Không có đường tắt, nên so sánh là công bằng.
2. **Genome là dữ liệu, không phải seed.** Genotype là một tập `Edit` cụ thể
   trỏ tới anchor đã resolve, không phải `(operator, seed)`. Nhờ vậy
   crossover = ghép hai tập, mutation có thể **xoá** edit, và attribution
   (C3) trả lời được "operator nào đóng góp bao nhiêu".
3. **Render tất định.** Genome luôn được áp lại từ `original.c` theo thứ tự
   canonical (tier → op id → anchor). Cùng genome ⇒ cùng file `.c`, từng byte.
4. **Không có biến đổi "ảo".** Mọi toán tử điều khiển luồng đều dựa trên đọc
   `static volatile`, nên `-O2` **không thể** hằng số hoá và xoá chúng. Một
   phép biến đổi bị optimizer nuốt mất không phải là biến đổi.
5. **Đo được, không phán đoán.** Mỗi toán tử khai báo `targets` (nhóm đặc
   trưng nó nhắm tới) và được kiểm chứng bằng ma trận `op × sample` với các
   proxy metric trên PE thật.
6. **Negative control bắt buộc.** Ba toán tử `comment_inject`,
   `whitespace_rand`, `ident_rename` **phải** cho ra binary giống hệt từng
   byte. Nếu không, toàn bộ số liệu vô hiệu.
7. **Build phải tất định.** Nếu hai lần build cùng một source cho ra hai
   binary khác nhau thì mọi kết luận "toán tử có tác dụng" đều là nhiễu. Hai
   nguồn nhiễu đã đo được và đã pin: `ld` đóng dấu `TimeDateStamp`/`CheckSum`
   (2 byte khác nhau giữa hai lần build), và GCC seed `-frandom-seed` từ **tên
   output** (đổi tên output ⇒ đổi toàn bộ binary). Cách xử lý ở §7.

---

## 2. Kiến trúc ba tầng

```
operators/
├── core/
│   ├── lexer.py      # tokenizer C, offset byte, bỏ comment & preprocessor
│   ├── index.py      # chỉ mục cấu trúc: function / statement / literal / call
│   ├── anchor.py     # Anchor + resolve() 5 mức tin cậy
│   ├── program.py    # Program = source + build config + helpers đã inject
│   ├── registry.py   # Operator, OperatorRegistry (enumerable, extensible)
│   ├── edit.py       # Edit, apply_edit() — cửa duy nhất, render() canonical
│   ├── genome.py     # Genome: crossover / mutate (add, reparam, delete)
│   ├── validate.py   # clang -fsyntax-only, MinGW cross-compile (staging pins)
│   └── pe.py         # PE parser tối giản (header, section, imports, strings)
├── ops/
│   ├── source_data.py       # T1 — data plane (8)
│   ├── source_control.py    # T2 — control flow (8)
│   ├── source_structure.py  # T4 — structure (4)
│   ├── build_meta.py        # build level (4)
│   ├── negative_control.py  # negative controls (3)
│   ├── helpers.py           # các block C được inject
│   ├── api_names.py         # 149 Win32 API quan sát được trên corpus
│   └── util.py              # predicate & tiện ích dùng chung
├── tests/            # unittest, không cần VM, không cần model
├── matrix.py         # CLI: python3 -m operators.matrix   (đo diện rộng)
├── tester.py         # CLI: python3 -m operators.tester   (kiểm tra từng cặp)
└── README.md         # ../test_operators.sh là wrapper của tester.py
```

### Tầng 1 — `Operator`

```python
Operator(
    id="str_encrypt", version=1,
    level="source",              # "source" | "build"
    tier="data",                 # data | control | structure | metadata
    description="...",
    targets=("strings", "byte_histogram", "byte_entropy"),
    anchor_kinds=("StringLiteral",),
    preconditions=("literal is not wide", ...),
    params_schema={"key": {"type": "integer", "minimum": 1, "maximum": 255}},
    needs_helpers=("decode",),
    apply_fn=..., accepts_fn=...,
)
```

Hợp đồng: `apply_fn(program, node, params)` **không bao giờ raise**. Nó trả về
`list[(start, end, replacement)]` hoặc `None` (từ chối áp dụng). Mọi exception
được `Operator.apply()` bắt và biến thành `status="rejected"`.

### Tầng 2 — `OperatorRegistry`

```python
registry.list()                 # enumerable → đưa vào prompt LLM
registry.get(op_id, version)    # resolve theo version
registry.register(op)           # mở rộng lúc chạy (LLM EXTEND)
registry.snapshot()             # JSON các op + version → reproducibility
registry.candidates(program)    # toàn bộ Edit đang áp được
```

`candidates()` là **không gian tìm kiếm thực tế**. GA lấy mẫu từ đây, LLM được
hiển thị đúng danh sách này ở chế độ `USE`.

### Tầng 3 — `apply_edit()`

```
apply_edit(program, edit, registry, validate=True, strict=False)
  ├─ op = registry.get(edit.op, edit.op_version)   → unknown_op
  ├─ nếu level == "build"  → cập nhật BuildConfig, xong
  ├─ anchor.resolve(index)     → unresolved / anchor_shape
  ├─ strict và quality == "ordinal"                 → anchor_weak
  ├─ op.apply(program, node, params)               → rejected
  ├─ apply_text_edits(...)  (kiểm tra overlap)     → overlap
  ├─ clang -fsyntax-only                           → syntax_error
  └─ Program mới
```

---

## 3. Anchor strategy

**Vấn đề:** toán tử cần biết sửa *ở đâu*, và địa chỉ đó phải còn đúng sau khi
các edit khác đã được áp.

**Anchor** = `(function, kind, ordinal, content_hash, shape)`

Ví dụ: `("main", "StringLiteral", 3, "a1b2c3d4e5f6", "str")`.

`shape` là chữ ký **cấu trúc** độc lập với nội dung: `call:printf`,
`fn:helper`, `decl:x`, `str`, `int`, `block`. Nó chỉ dùng để bác nghiệm
trường hợp ordinal trượt sang node khác, không phải bằng chứng identity.

**Resolve 5 mức:**

| Mức | Điều kiện | Ý nghĩa |
|---|---|---|
| `exact` | ordinal **và** hash khớp | vị trí không đổi |
| `hash` | chỉ hash khớp | node bị dịch do edit trước chèn/xoá |
| `ordinal` | chỉ ordinal khớp **và** `shape` khớp | node bị edit trước viết lại nội dung — identity chỉ còn dựa vào vị trí, **cảnh báo** |
| — (`anchor_shape`) | ordinal khớp nhưng `shape` khác | ordinal đã trượt sang node khác ⇒ **reject**, không sửa nhầm |
| — (`unresolved`) | không mức nào khớp | **drop edit**, không sinh code rác |

Trên 41.456 lần resolve sau 1 edit: `exact` 81,57%, `hash` 14,39%,
`ordinal` 4,02%, unresolved 0,02%. Nghĩa là **96%** trường hợp được xác định
bằng nội dung, chỉ ~4% phải dựa vào vị trí.

**Canonical re-apply:** genome luôn được render lại từ `original.c`:

```
1. sort edits theo (tier_rank, op_id, op_version, anchor_key, params)
2. áp từng edit lên source hiện tại
3. anchor không resolve → drop, ghi log; render trả .applied/.dropped/.weak
4. sau mỗi edit: clang -fsyntax-only
```

Sắp xếp có cả `params` để là **total order**: hai edit cùng op, cùng anchor
khác tham số (chỉ có thể xuất hiện do reparam) không còn phụ thuộc thứ tự
chèn. Nhờ vậy `render(genome)` là hàm thuần: cùng *tập* edit ⇒ cùng `.c`.
Đây là điều kiện để crossover có nghĩa và để tái lập thí nghiệm.

**Drop không im lặng.** `render()` trả `RenderResult` với `.applied`,
`.dropped`, `.weak`, `.complete`; `Genome.render_checked()` raise `GenomeError`
nếu có edit bị drop. Pipeline đo (matrix, GA fitness) phải dùng bản checked:
một genome 5 edit bị drop còn 2 mà vẫn được chấm điểm là số liệu sai.

---

## 4. Genome

```python
Genome(build=BuildConfig(("-s",)), edits=(Edit(...), Edit(...)))
```

* `crossover(a, b, rng)` — hợp hai tập edit rồi cắt ngẫu nhiên.
* `mutate(registry, program, rng)` — ba chiến lược:
  * `add` (55%): bốc một `Edit` mới từ `registry.candidates()`;
  * `reparam` (25%): đổi tham số số nguyên trong `params_schema`;
  * `delete` (20%): **xoá** một edit — cần cho action minimisation và C3.
* `with_edit(e)` — **thay thế** edit cùng `identity = (op, op_version, anchor)`,
  kể cả khi tham số khác. Đây là chỗ dễ sai: nếu key theo `Edit.key` (có cả
  params) thì một reparam sẽ *thêm* edit thứ hai tại cùng vị trí thay vì thay
  cái cũ.
* `deduped()` — khử trùng theo `identity`.
* `problems(registry)` — kiểm tra tĩnh: op/version không có trong pool,
  identity trùng, anchor thiếu/sai tầng.
* `render_checked(program, registry)` — như `render` nhưng raise `GenomeError`
  nếu có edit bị drop; dùng cho mọi phép đo.
* `to_dict()` / `from_dict()` — lưu vết thí nghiệm. `Edit.from_dict` **bắt
  buộc** có `op_version`; thiếu là `ValueError`, không lặng lẽ mặc định v1.

`Edit.make(op, anchor, *, version=N)` cũng bắt buộc `version` (keyword-only).
`Edit.current(registry, op, anchor, **params)` là cách thuận tiện để luôn pin
đúng version hiện tại của pool.

---

## 5. Danh sách toán tử (27)

### T1 — Data plane (8)

| id | Cơ chế | Anchor | Nhắm tới |
|---|---|---|---|
| `str_encrypt` | thay `"abc"` bằng `c1_dec((unsigned char[]){...}, n, k)` — XOR theo vị trí, giải mã tại chỗ | `StringLiteral` | strings, histogram, entropy |
| `str_split` | thay `"abc"` bằng `((const char[]){97,98,99,0})` | `StringLiteral` | strings, histogram |
| `api_indirect` | `CreateThread(...)` → `C1_FN(CreateThread)(...)` — resolve bằng `GetProcAddress` | `CallExpr` | imports, strings |
| `api_indirect_hash` | resolve bằng DJB2 hash + tên bị XOR | `CallExpr` | imports, strings |
| `data_section_inject` | thêm blob `used` vào section mới `.datasec` | `Function` | sections, histogram |
| `rodata_inject` | thêm blob `used` vào `.rdata` | `Function` | histogram, entropy |
| `benign_iat` | tham chiếu API lành tính để chúng vào IAT | `Function` | imports |
| `globalize_locals` | local vô hướng trong `main` → `static volatile` toàn cục | `Decl` | sections, histogram |

### T2 — Control flow (8)

| id | Cơ chế | Anchor | Nhắm tới |
|---|---|---|---|
| `const_split` | `4096` → `(4096 + (int)c1_vz)` | `IntegerLiteral` | histogram |
| `expr_rewrite` | đảo toán tử đầu của điều kiện, cộng thêm opaque-zero | `If`/`While`/`For` | histogram |
| `opaque_pred` | bọc statement trong `if (c1_opq()) { ... }` | `Stmt` | CFG, size |
| `dead_branch` | chèn `if (c1_opq_false()) { c1_dead(); }` | `Stmt` | CFG, size |
| `stmt_reorder` | hoán vị hai biểu thức độc lập liền nhau | `Stmt` | CFG |
| `loop_form` | `for (A; B; C) S` → `{ A; while (B) { if (c1_opq_false()) break; S; C; } }` | `For` | CFG |
| `branch_invert` | `if (c) A else B` → `if (!c) B else A` | `If` | CFG |
| `call_via_pointer` | gọi hàm nội bộ qua con trỏ `c1_fpid` | `CallExpr` | CFG |

### T4 — Structure (4)

| id | Cơ chế | Anchor | Nhắm tới |
|---|---|---|---|
| `outline_fn` | tách statement chỉ dùng biến toàn cục thành hàm `static noinline` | `Stmt` | size, CFG |
| `split_main` | chèn lời gọi prelude `noinline` ở đầu `main` | `Function` | size, CFG |
| `wrap_function` | đổi tên hàm `static` thành `_impl`, thêm trampoline `noinline` | `Function` | size, CFG |
| `fn_merge` | thêm dispatcher hai nhánh opaque trước hàm `static` | `Function` | size, CFG |

### Build level (4)

| id | Cờ | Nhắm tới |
|---|---|---|
| `build_strip` | `-s -fno-ident` | header, size, strings |
| `build_subsystem` | `-mwindows` | header (Subsystem) |
| `build_stack` | `-Wl,--stack,N` | header (SizeOfStackReserve) |
| `build_align` | `-Wl,--section-alignment,0x2000 -Wl,--file-alignment,0x400` | sections, size |

> ⚠️ `build_strip` xoá bảng symbol và chuỗi `GCC: (...)`. Đây là hiệu ứng rất
> lớn (**trung bình −223 KB** trên corpus; mẫu `g1_01` giảm 231 KB) và **phải
> được báo cáo tách riêng** trong C3, nếu không nó sẽ lấn át attribution của
> các toán tử source-level.

> ⚠️ **Bài học đo được (v1 → v2).** Ba toán tử ban đầu chỉ *viết lại* source mà
> không để lại dấu vết nào cho optimizer, và `-O2` đã xoá sạch chúng:
>
> | toán tử | v1 yield | nguyên nhân | sửa |
> |---|---:|---|---|
> | `outline_fn` | **0/33** | hàm `static` một điểm gọi bị inline ngược | `__attribute__((noinline))` |
> | `wrap_function` | **8/16** | trampoline bị inline vào caller | `noinline` trên **cả** trampoline và `_impl` |
> | `loop_form` | **0/13** | `for`→`while` là cùng một CFG, GCC canonicalise | chèn `if (c1_opq_false()) break;` |
> | `globalize_locals` | **24/29** | scalar file-scope vẫn được giữ trong thanh ghi | `static volatile` |
>
> Đây chính là lý do tồn tại của nguyên tắc 4: **một phép biến đổi mà optimizer
> chứng minh được là no-op thì không phải là biến đổi.** Con số yield trong
> `reports/MATRIX.md` là thứ duy nhất phân biệt hai trường hợp này.



### Negative control (3)

| id | Kỳ vọng |
|---|---|
| `comment_inject` | binary **giống hệt** |
| `whitespace_rand` | binary **giống hệt** |
| `ident_rename` | binary **giống hệt** |

---

## 6. Helper được inject

Chỉ inject khi toán tử cần, mỗi block tự bảo vệ bằng `#ifndef` nên thứ tự
inject không quan trọng.

| block | nội dung | dùng bởi |
|---|---|---|
| `volatile` | `c1_vz`, `c1_opq()`, `c1_opq_false()` | const_split, expr_rewrite, opaque_pred, dead_branch, fn_merge |
| `decode` | `c1_dec(buf, n, key)` — giải mã tại chỗ, không shared state | str_encrypt |
| `resolve` | `c1_gpa`, `c1_gpah`, `c1_djb2`, macro `C1_FN` | api_indirect, api_indirect_hash |
| `fpid` | `c1_fpid(void*)` — noinline identity | call_via_pointer |
| `dead` | `c1_dead()` — payload nhánh chết | dead_branch, branch_invert |

**Tại sao `static volatile`?** Vì `if (sizeof(void*) >= 4)` là hằng số
compile-time và bị `-O2` xoá — đúng lỗi của pool cũ. Đọc một object
`volatile` thì compiler **buộc phải** phát sinh load và không thể chứng minh
nhánh là luôn đúng/sai.

`c1_dec` giải mã **tại chỗ** trên compound literal thuộc block gọi, nên không
có buffer chia sẻ ⇒ an toàn với đa luồng (`g7_03`).

---

## 7. Cổng kiểm chứng

| Cổng | Công cụ | Thời gian | Tác dụng |
|---|---|---|---|
| G1 | `clang -fsyntax-only` | ~0.5 s | loại source hỏng ngay tại lúc mutate |
| G2 | `x86_64-w64-mingw32-gcc -O2` | ~0.7 s | sinh PE ứng viên |
| G3 | C1 verifier trong guest | ~10 s | chứng minh hành vi (cần VM) |

G1 + G2 chạy được trên máy Linux không cần VM. G3 **đã được cài**
(`operators.tester test` hoặc `test_dataset_and_verifier.sh test`), nhưng cần Windows guest đang
chạy; trên máy hiện tại VM tắt nên mọi cột C1 là `not_run`/`UNDETERMINED`,
không bao giờ được điền bằng suy đoán.

### 7.1 Pin tính tất định của build

Ba thay đổi nhỏ nhưng là điều kiện tiên quyết của mọi phép đo:

| Nhiễu | Bằng chứng | Cách pin |
|---|---|---|
| `ld` đóng dấu thời gian | cùng source, cùng tên output, build 2 lần → khác **2 byte** tại offset `0x89` (`TimeDateStamp`) và `0xD9` (`CheckSum`) | `-Wl,--no-insert-timestamp` |
| GCC seed từ tên output | cùng source, output `a.exe` vs `b.exe` → hash khác hoàn toàn | staging name cố định `.__c1_stage.exe`, rồi `move` |
| GCC nhúng tên source | candidate là file `.c` khác tên ⇒ object khác | staging source cố định `.__c1_stage.c` |

Tất cả nằm trong `core/validate.py` (`STAGE_SOURCE`, `STAGE_OUTPUT`,
`REPRODUCIBLE_FLAGS`). Đổi ba hằng số này là đổi toàn bộ số liệu, nên chúng là
một phần của **hợp đồng thực nghiệm**, không phải chi tiết cài đặt.

Hệ quả: `yield` trong ma trận có nghĩa. Không có các pin này, `yield` sẽ là
100% một cách hiển nhiên và negative control không bao giờ pass.

**Khoá staging.** Tên staging phải cố định (chúng được nhúng vào PE), nên hai
tiến trình build cùng một sample — hoặc dùng chung thư mục output — sẽ ghi đè
lên nhau. Thực tế đã xảy ra: chạy `matrix` song song với `test_ops` sinh ra
`fn_merge: syntax_error` giả, vì tiến trình kia ghi đè `.__c1_stage.c` giữa
bước `clang` và bước `gcc`. `core/validate.py` giờ lấy advisory lock
(`flock`) theo từng thư mục staging, theo thứ tự đã sắp xếp để tránh deadlock.
Byte output không đổi (hash `ae0b1660…` trước và sau khi thêm lock là như
nhau), nhưng build song song an toàn.

**Chống lỗi I/O tạm thời.** Corpus nằm trên mount Windows của WSL; đọc file
ngay sau khi ghi có thể trả `EFAULT` ("Bad address"). `core/pe.read_bytes_retry`
thử lại với back-off; `matrix` bọc từng cell trong `try/except` (một cell lỗi
thành `status="error"` thay vì giết cả run) và ghi checkpoint sau **mỗi mẫu**,
nên crash ở mẫu 30/35 không mất 29 mẫu đã đo.

**Pin phiên bản.** `matrix.json` (schema 2) ghi thêm:

* `toolchain`: dòng đầu của `x86_64-w64-mingw32-gcc --version`;
* `shared_hash`: sha256 của **toàn bộ** `dataset/shared` (tên + nội dung);
* `pool`: map `{op_id: version}` tại thời điểm đo;
* `op_version` **trong từng cell đo**.

`shared_hash` là input thứ ba của một measured binary, bên cạnh toolchain và
pool: mọi mẫu đều `#include` header C1 trong `dataset/shared`, nên sửa một
header sẽ đổi PE của **cả 35 mẫu** dù không toán tử nào thay đổi. Thiếu pin này,
`--resume` có thể ghép cell đo trước khi sửa header với baseline đo sau khi sửa
— một báo cáo trông hợp lệ nhưng so sánh hai môi trường khác nhau. `tester`
cũng dùng cùng fingerprint này trong cache key của `original.exe` và ghi nó
vào `result.json`, nên sửa header sẽ tự động rebuild baseline.

`matrix --check` fail nếu:

* một cell được đo bằng version khác version hiện tại của pool (hoặc cell cũ
  không có `op_version`);
* header lưu trong report khác `toolchain`/`shared_hash` hiện tại.

`--resume` chỉ giữ cell khi **cả** toolchain và `shared_hash` khớp chính xác;
nếu khác (hoặc report cũ chưa có trường này), nó in cảnh báo và chạy lại toàn
bộ. `--from-json` từ chối merge file đo trong môi trường khác; report cũ chưa
có `shared_hash` được chấp nhận **một lần** để tái sinh report kèm hash.

Lý do: PE delta phụ thuộc cả toolchain, operator **và** header; một báo cáo còn
trích cell v1 sau khi op lên v2 là đang đo code không còn tồn tại. Khi bump
version, phải đo lại đúng ops đó:

```bash
python3 -m operators.matrix --ops str_encrypt,api_indirect_hash \
    --out /tmp/partial.json
python3 -m operators.matrix --from-json operators/reports/matrix.json,/tmp/partial.json
```

Lần đo lại gần nhất: `str_encrypt` và `api_indirect_hash` bump 1 → 2 vì bản
sửa UB (§8.3) đổi byte sinh ra; toàn bộ 945 cell được đo lại dưới schema 2.


---

## 8. Cách chạy

Từ `sources/`:

```bash
# unit test nhanh (không clang, không VM)
python3 -m unittest operators.tests.test_core -v

# cổng báo cáo: version/toolchain/shared-header/staleness của matrix (schema 2)
python3 -m unittest operators.tests.test_matrix -v

# integration: mọi toán tử phải apply + compile
python3 -m unittest operators.tests.test_ops -v

# negative control: phải byte-identical trên 35 mẫu (~4 phút)
python3 -m unittest operators.tests.test_negative_controls -v

# toàn bộ
python3 -m unittest discover -s operators/tests -p 'test_*.py'

# công cụ kiểm thử thủ công từng cặp (op × mẫu), xem §8.2
python3 -m unittest operators.tests.test_tester -v

# ma trận op × sample
python3 -m operators.matrix
python3 -m operators.matrix --samples g7 --ops str_encrypt,api_indirect
python3 -m operators.matrix --strategy all --limit 3

# tái lập byte: rebuild một artefact đã đo và so sha256
python3 -m operators.tester rebuild str_encrypt g1_01
python3 -m operators.tester rebuild --dir build/operators/manual/g1_01_local_thread/str_encrypt/c0000
```

Kết quả ma trận: `operators/reports/matrix.json` + `operators/reports/MATRIX.md`.

### Cột trong ma trận

| Cột | Ý nghĩa |
|---|---|
| `candidate` | số mẫu mà toán tử có ít nhất một anchor hợp lệ |
| `applied` | số mẫu áp được và source vẫn parse |
| `built` | số mẫu cross-compile thành công |
| `yield` | số mẫu cho binary **khác** bản gốc |
| `size_delta` | `size(mutant.exe) − size(original.exe)` (byte) |
| `histogram_l1` | `Σ |norm(mutant)[b] − norm(original)[b]|` với `norm = count/len × 1000`; chuẩn hoá theo độ dài nên **không** bị thổi phồng bởi chênh lệch kích thước. `0` = phân bố byte giống hệt; sửa header 3 byte như `build_stack` cho `0.0`, còn `build_strip` cho `666.0` |
| `diff_bytes` | số byte thực sự khác so với bản gốc. Lưu ý: toán tử **chèn** (thêm section/blob) làm mọi offset phía sau dịch đi, nên con số này gần bằng kích thước file — đọc độ lớn thật bằng `mean Δsize` |
| `c1` | `not_run` ở v1; điền sau khi có VM |

`apply%`, `build%`, `yield%` là **có điều kiện theo tầng trước**: `build%` tính
trên số ô đã apply, `yield%` tính trên số ô đã build. Nhờ vậy toán tử có điều
kiện (ví dụ `call_via_pointer` chỉ có mặt ở 43% số mẫu) không bị trừ điểm vì
những mẫu mà nó không có việc gì để làm. Cột `coverage` cho biết độ phủ.

### 8.1 Kết quả v1 — 27 toán tử × 35 mẫu = 945 ô

Đo lại ngày 2026-12-11 (schema 2, code sau §8.4), `--strategy first` (một
candidate/op/mẫu), toàn bộ trên Linux, không VM, không model. Report được tái
sinh ngày 2026-12-12 để ghi thêm `shared_hash`; các cell không được đo lại vì
header và pool không đổi (`--check` xác nhận).

| chỉ số | kết quả |
|---|---|
| toolchain | `x86_64-w64-mingw32-gcc (GCC) 16-win32` |
| ô | 945 = **827 `ok`** + 118 `no_candidate` (toán tử không có chỗ áp trên mẫu đó) |
| toán tử có ít nhất một candidate | 27/27 |
| ô apply được | 100% (trên số có candidate) |
| ô build được | 100% |
| ô cho binary khác bản gốc | **100%**, trừ `stmt_reorder` 97% (28/29) |
| 3 negative control | **0 ô đổi binary** — đúng như thiết kế |

Toàn bộ `MATRIX.md` nằm ở `operators/reports/`. Kiểm tra cổng DoD:

```bash
python3 -m operators.matrix --from-json operators/reports/matrix.json --check
```

In ra `[+] definition-of-done: PASS` và trả mã thoát 0. Nếu lần đo trước bị
ngắt, `--resume` giữ các cell đã đo đúng version hiện tại và chỉ chạy phần còn
lại:

```bash
python3 -m operators.matrix --resume        # dùng checkpoint trong reports/matrix.json
```

Các toán tử **có điều kiện** (coverage < 100%) và lý do — cần nêu trong paper
để không ai hiểu nhầm là "toán tử yếu":

| toán tử | coverage | lý do |
|---|---:|---|
| `loop_form` | 37% | chỉ mẫu có vòng `for` |
| `call_via_pointer` | 43% | chỉ mẫu có lời gọi hàm do người dùng định nghĩa |
| `fn_merge`, `wrap_function` | 46% | chỉ mẫu có hàm `static` không phải `main` |
| `api_indirect`, `api_indirect_hash` | 77% | chỉ mẫu gọi Win32 API nằm trong `api_names.py` |
| `const_split` | 80% | chỉ literal số nguyên dương trong biểu thức |
| `stmt_reorder` | 83% | cần hai câu lệnh rời nhau hoàn toàn |
| `globalize_locals` | 83% | chỉ scalar khai báo một lần trong `main` |
| `outline_fn` | 94% | statement không dùng biến local và không phải khai báo |
| `ident_rename` | 97% | một mẫu không có biến local để đổi tên |

### 8.2 Kiểm thử thủ công từng toán tử — `operators/tester.py`

Ma trận trả lời "cả pool có chạy trên cả corpus không". Khi cần xem **một**
toán tử làm gì trên **một** mẫu cụ thể (đọc diff, build, chạy C1 trong guest),
dùng `tester`:

```bash
cd sources

./test_operators.sh list                                   # 27 toán tử + 35 mẫu
./test_operators.sh list --coverage                        # thêm số candidate/mẫu

./test_operators.sh candidates str_encrypt g1_01           # các anchor khả dụng
./test_operators.sh show  str_encrypt g1_01                # diff, không build, không ghi file
./test_operators.sh apply str_encrypt g1_01                # ghi mutated.c
./test_operators.sh build str_encrypt g1_01                # + cross-compile + Δ PE
./test_operators.sh rebuild str_encrypt g1_01              # build lại, so sha256 với result.json
./test_operators.sh rebuild --dir build/operators/manual/g1_01_local_thread/str_encrypt/c0000
./test_operators.sh test  str_encrypt g1_01                # + C1 round-trip (cần VM)

./test_operators.sh sweep str_encrypt                      # 1 op × 35 mẫu
./test_operators.sh sweep g3_02 --ops all                  # 1 mẫu × 27 op
./test_operators.sh sweep --ops all --vm                   # 945 cặp, có C1

./test_operators.sh repl                                   # đi từng cặp bằng tay
```

(`./sources/test_operators.sh` cũng chạy được từ repo root; nó chỉ `cd` vào
`sources/` rồi gọi `python3 -m operators.tester`, đúng quy ước của
`test_dataset_and_verifier.sh`.)

`repl` là chế độ "thủ công" thật sự: in từng cặp `(op, sample)` kèm diff, rồi
nhận lệnh `a` (apply) / `b` (build) / `t` (test C1) / `c<N>` (chọn candidate) /
`n`,`p` (tiến, lùi) / `?` / `q`. `--ops`/`--samples` thu hẹp phạm vi trước khi
đi, ví dụ `repl --ops str_encrypt --samples g6`.

**Chọn candidate.** Một toán tử source-level thường có nhiều vị trí áp được
trong cùng một mẫu (`str_encrypt` có 17 ở `g1_01_local_thread`).
`--candidate 0` là candidate đầu theo thứ tự corpus — đúng cái mà
`operators.matrix --strategy first` đo, nên một lần chạy tay và một ô trong ma
trận nói về **cùng một edit**.

**Artefact** (gitignore, nằm ngoài repo):

```
build/operators/manual/
├── <sample>/original.exe              bản gốc, build 1 lần, cache
├── <sample>/original.meta.json        sha256(source)+flags+shared_hash (cache key)
├── <sample>/baseline.json             kết quả C1 của bản gốc (cache)
├── <sample>/<op>/c0000/<sample>.c     source đã biến đổi
├── <sample>/<op>/c0000/<sample>.exe   binary
├── <sample>/<op>/c0000/edit.json      anchor + params đã dùng
├── <sample>/<op>/c0000/recipe.txt     lệnh gcc để đọc/kiểm tra (không byte-identical)
├── <sample>/<op>/c0000/rebuild.exe    do `rebuild` sinh ra, để so sha256
├── <sample>/<op>/c0000/result.json    apply/build/Δ PE/flags/shared_hash/C1
└── manual_log.csv                     append-only, 1 dòng mỗi lần build/test
```

File nguồn được đặt tên theo **sample** chứ không phải `mutated.c` vì
`test_dataset_and_verifier.sh` suy ra `SAMPLE_ID` từ tên file; đặt sai tên là proof C1 không
verify được. `recipe.txt` build lại được nhưng **không** cho đúng từng byte, vì
bản đo đi qua staging name cố định (`.__c1_stage.c`/`.__c1_stage.exe`). Muốn
kiểm tra tái lập byte, dùng:

```bash
./test_operators.sh rebuild --dir build/operators/manual/g1_01_local_thread/str_encrypt/c0000
```

Lệnh này biên dịch lại qua `compile_program` (đúng staging name) và so sha256
với `result.json`: `BYTE-IDENTICAL` (mã 0) hoặc `DRIFT` (mã 1). `result.json`
cũng lưu `flags` của build-level operator để rebuild `--dir` tái lập được cả
`build_strip`.

**Build & C1.** Bước build dùng `core/validate.compile_program` — cùng recipe
với `test_dataset_and_verifier.sh` (`-O2`, auto-lib, `-I dataset/shared`) cộng các pin tất định ở
§7.1. Bước VM gọi lại `test_dataset_and_verifier.sh push/run/pull/verify/del` thay vì tự viết
`vmrun`, nên không lặp lại logic chuyển path WSL.

`test` chạy **baseline trước**: nếu bản gốc không `PASSED_TEST` trong trạng
thái VM hiện tại thì một mutant `FAILED` không quy được cho toán tử. Verdict
baseline được cache ở `baseline.json` (1 lần/mẫu/phiên); `--baseline-force`
buộc đo lại, `--no-baseline` bỏ qua (chỉ nên dùng khi đã biết VM sạch).

**Mã thoát và verdict**

| mã | nghĩa |
|---:|---|
| 0 | mọi cặp đúng hợp đồng: apply → build → binary đổi (control: không đổi); với `--vm` thêm `PASSED_TEST` |
| 1 | có ít nhất một cặp vi phạm (in rõ ở cuối `sweep`) |
| 2 | chọn sai toán tử/mẫu/candidate, hoặc `rebuild --dir` không tìm thấy artefact — lỗi dùng công cụ, không phải kết quả đo |

`C1_UNDETERMINED` / `NO_VM` **không** phải fail: nghĩa là chưa đo được. Đây
đúng là trạng thái của máy không có VM, và nó khác với "toán tử làm hỏng
hành vi".

**Vì sao `sweep` chạy tuần tự.** `core/validate.py` đã có `flock` theo từng
thư mục staging, nên hai build song song **không còn** ghi đè `.__c1_stage.c`
của nhau (byte output không đổi; xem §7.1). `sweep` vẫn chạy tuần tự vì đầu ra
một dòng/pair dễ đọc và dễ so, và vì chặng C1 dùng một VM duy nhất — chạy song
song không tăng thông lượng ở đó. Nếu cần tăng tốc phần build, có thể
song song hoá sau này mà không phải sửa staging.

### 8.3 Lỗi tìm được khi kiểm thử thủ công (và vì sao ma trận không thấy)

`tester` in ra cả **diagnostic của compiler khi build thành công**. Đây không
phải chi tiết vụn: lần chạy đầu tiên của `str_encrypt` cho

```
warning: writing 1 byte into a region of size 0 [-Wstringop-overflow=]
  130 |     b[n] = 0u;
      |     ~~~~~^~~~
note: at offset 7 into destination object '<U3b48>' of size 7
```

`c1_dec` ghi NUL tại `b[n]`, nhưng compound literal được phát ra chỉ có đúng
`n` byte ⇒ **ghi quá 1 byte ra ngoài object** (UB, may mắn không crash).
`api_indirect_hash`/`c1_gpah` mắc cùng lỗi. Sửa: phát thêm một phần tử `0x00`
(`source_data.py`), nên `b[n]` luôn nằm trong mảng.

| | trước | sau |
|---|---|---|
| `str_encrypt` × 35 | apply/build/yield 35/35 | **không đổi** (35/35) |
| `api_indirect_hash` × 35 | 27/27 | **không đổi** (27/27) |

Điểm cần nói trong báo cáo: **ma trận không thể bắt được lỗi này.** Build
thành công, binary khác bản gốc, nên cả `build` và `yield` đều 100%. Chỉ có
đọc source sinh ra (hoặc đọc diagnostic) mới thấy. Đó chính là lý do tồn tại
của công cụ này bên cạnh `operators.matrix`: ma trận đo *tỉ lệ*, tester kiểm
tra *tính đúng đắn của từng phép biến đổi*.

### 8.4 Gia cố sau audit (schema 2)

Đợt audit anchor/genome phát hiện sáu lỗi correctness. Tất cả đã sửa và có test
hồi quy trong `tests/test_core.py` / `tests/test_ops.py`.

| # | Lỗi | Biểu hiện thực tế | Sửa |
|---|---|---|---|
| 1 | `Genome.with_edit`/`deduped`/`crossover` key theo `Edit.key` (gồm params) | reparam tại cùng anchor **thêm** edit thứ hai thay vì thay cái cũ; genome 1 edit thành 2 | key theo `Edit.identity = (op, op_version, anchor)` |
| 2 | `canonical_order` không có `params` trong sort key | hai edit cùng op/anchor khác params so sánh bằng nhau → Python stable sort rơi về thứ tự chèn; cùng *tập* edit cho `.c` khác nhau | thêm `repr(params)`, thành total order |
| 3 | `render` drop im lặng | pool v2 + genome v1 → `unknown_op` → render ra **đúng chương trình gốc**, không báo lỗi; fitness vẫn chấm | `RenderResult(.applied/.dropped/.weak/.complete)`; `Genome.render_checked()` raise `GenomeError`; `Genome.problems()` |
| 4 | `Edit.make(..., version=1)` và `Edit.from_dict` mặc định `op_version=1` | version skew không ai phát hiện | `version` keyword-only bắt buộc; `from_dict` raise nếu thiếu; thêm `Edit.current(registry, ...)` |
| 5 | `tester.reference_build` cache chỉ theo tên `original.exe` | sửa sample/header rồi chạy lại → baseline cũ, mọi delta vô nghĩa | sidecar `original.meta.json` chứa sha256(source) + flags + `shared_hash`; lệch là rebuild |
| 6 | `str_encrypt`/`api_indirect_hash`: compound literal thiếu byte NUL | UB `-Wstringop-overflow` (§8.3) | thêm `0x00`; bump version 1 → 2 và đo lại |

**Anchor `shape`.** Trước đây ordinal là fallback duy nhất khi text đổi, nên
một ordinal bị trượt có thể sửa nhầm node. Thêm `shape` cấu trúc và **reject**
khi shape không khớp (mức `anchor_shape`). Đo trên 350 genome ngẫu nhiên × 3
edit: **1050/1050 apply, 0 drop**, trong đó 6,9% resolve bằng `ordinal`.

**Ordinal sau khi population đổi → `anchor_shifted`.** Ordinal là chỉ số trong
tập node cùng kind; nếu một edit trước đó chèn/xoá node cùng kind thì chỉ số
không còn định danh anchor. Hash thường bắt được, nhưng sau một phép viết lại
cấu trúc thì hash cũng mất, và ordinal có thể rơi đúng vào node **cùng shape**.
Đo thực tế: ghép `loop_form` (đổi `for` → `while`) với `opaque_pred` tại cùng
anchor trên toàn corpus — 33 cặp:

| kết quả | số cặp | nghĩa |
|---|---:|---|
| `unresolved` | 21 | hết node ở ordinal đó |
| `anchor_shifted` | 10 | ordinal trỏ sang vòng `for` **khác** cùng shape → drop |
| `hash` | 2 | text chưa đổi, resolve an toàn |

Trước khi có luật này, 10 cặp đó được apply với `quality=ordinal` và sửa nhầm
vòng lặp. `render` giờ so population của kind tại thời điểm anchor được tạo với
population hiện tại; nếu khác và chỉ còn ordinal thì drop với `anchor_shifted`.

Mức độ dịch ordinal sau 1 edit (thống kê trên toàn corpus):

| toán tử | Stmt shift | If shift | ghi chú |
|---|---:|---:|---|
| `split_main` | 46,1% | 0% | chèn `main` mới |
| `loop_form` | 38,0% | 41,0% | đổi `for` → `while` |
| `opaque_pred` | 37,6% | 36,5% | bọc statement trong `if` |
| `dead_branch` | 36,8% | 37,0% | chèn nhánh trước statement |
| ops tier data | 0% | 0% | không chèn statement |

Đây là lý do `quality == "ordinal"` giờ được in thành cảnh báo trong `tester`
và ghi vào `result.json` (`"quality": "ordinal"`), thay vì chỉ hiện
`resolve=ordinal` như một dòng thông tin.

**Giới hạn còn lại của cơ chế:** `shape` là guard, không phải bằng chứng
identity. Node vừa đổi text vừa đổi ordinal vẫn có thể trùng shape; luật
population chặn phần lớn trường hợp nhưng không chứng minh được identity. Khi
cần chắc chắn, render với `strict=True` (từ chối mọi resolve `ordinal`) hoặc
áp từng edit một.

---

## 9. Thêm một toán tử mới

```python
# ops/source_data.py
def _my_op_accepts(program, node):
    return node.func is not None and "..." in program.text(node.start, node.end)

def _my_op_apply(program, node, params):
    return [(node.start, node.end, "replacement")]

registry.register(Operator(
    id="my_op", version=1, level="source", tier="data",
    description="...", targets=("strings",),
    anchor_kinds=("StringLiteral",),
    apply_fn=_my_op_apply, accepts_fn=_my_op_accepts,
))
```

Quy tắc:

1. `apply_fn` **không raise**, trả `None` khi không áp được.
2. Chỉ trả về text edit nằm trong `[node.start, node.end]` hoặc là insertion.
3. Nếu cần helper, khai báo `needs_helpers` và gọi `helper_edits()`.
4. Tăng `version` khi thay đổi hành vi — genome cũ sẽ không resolve nhầm.
5. Thêm test vào `tests/test_ops.py`.

### LLM EXTEND

Operator do LLM sinh ra phải qua cổng:

1. **deterministic** — chạy 2 lần trên cùng fixture cho cùng output;
2. **parses** — `clang -fsyntax-only` trên ≥ 3 fixture;
3. **metadata** — khai báo `targets`, `preconditions`, `params_schema`;
4. **sandbox** — subprocess, timeout, không network.

Operator được đăng ký với `origin="llm:gen<N>"`, và mọi `Edit` giữ nguyên
`origin` ⇒ C3 trả lời được "operator do LLM tự nghĩ có tốt hơn operator
builtin không?".

---

## 10. Giới hạn đã biết (v1)

| Giới hạn | Ảnh hưởng | Kế hoạch |
|---|---|---|
| C1 đã cài nhưng **chưa đo** (VM trên máy này đang tắt) | chưa chứng minh bảo toàn hành vi; cột `c1` là `not_run` | bật VM rồi chạy `./test_operators.sh test <op> <sample>` (§8.2) để điền từng ô |
| Chưa có EMBER/MalConv weights | chưa có Δ detection | v1.1 |
| `outline_fn` chỉ nhận statement không dùng biến local; 7% candidate bị `clang` từ chối vì callee chưa có prototype | apply 93% thay vì 100% | thêm prototype cho callee |
| `stmt_reorder` yêu cầu hai câu lệnh rời nhau hoàn toàn; 1/29 trường hợp optimizer xoá câu lệnh thứ nhất nên hoán vị không đổi binary | yield 97% (28/29) | nới điều kiện sau khi có phân tích phụ thuộc |
| `api_indirect` vẫn để lộ tên API dưới dạng string (`#name`) | strings không đổi | dùng `api_indirect_hash` cho mục tiêu đó |
| `build_stack` và `build_subsystem` chỉ đổi 3–4 byte trong PE header | `histogram_l1 = 0`, nhưng `diff_bytes > 0` | đúng bản chất: đây là header-level operator |
| Build recipe cố định `-O2` | `build_strip` là biến thiên lớn nhất | báo cáo tách riêng trong C3 |
| `ident_rename` chỉ đổi biến local | không đổi symbol table | đúng thiết kế: đây là negative control |
| `operator` chỉ giữ **một** version (dict `op_id → Operator`) | bump version làm genome cũ `unknown_op`; không render lại được thí nghiệm cũ nếu không giữ snapshot | lưu `registry.snapshot()` + `matrix.json.pool` theo từng lần chạy; archive report |
| `shape` chỉ là guard cấu trúc, không phải identity | 4% resolve dựa vào `ordinal`; node đổi cả text lẫn ordinal có thể trùng shape | dùng `strict=True` hoặc áp từng edit khi cần chắc chắn |
| Ma trận đo `--strategy first`, tức candidate 0 mỗi op/mẫu | chưa nói gì về toàn bộ không gian candidate (ví dụ `str_encrypt` có 17 vị trí trong `g1_01`) | báo cáo như "per-operator reachability", không phải "per-site yield" |
| `matrix` đo proxy PE, chưa có Δ detection | chưa chứng minh hiệu quả trước detector | v1.1 khi có EMBER/MalConv weights |
| Bằng chứng benchmark hiện tại là **static-only** (`clamav,ember,malconv` cấu hình tĩnh) | không được viết như "bypass CAPE/Defender" | khi có VM/weights, chạy CAPE + Defender và báo cáo thành bảng riêng |

---

## 11. Câu hỏi khái niệm (Q&A)

Phần này gom các điểm dễ nhầm khi đọc code; mỗi mục chỉ nêu điều cần thiết để
diễn giải số liệu đúng.

### 11.1 Genotype và phenotype

* **Genotype** = `Genome(build, edits)`: `edits` là tập `Edit` cụ thể
  `(op, op_version, anchor, params)`. Đây là thứ GA/LLM thêm, xoá, reparam,
  crossover; `to_dict()` lưu được ra JSON.
* **Phenotype** = `original.c --render(genome)--> mutant.c --gcc--> mutant.exe`
  cùng hành vi C1 và điểm detector. Trong luận văn, phenotype là **artifact +
  hành vi + điểm số**, không chỉ file `.c`.

Ánh xạ genotype → phenotype là **hàm tất định nhưng không toàn phần**: cùng
genome luôn cho cùng `.c` (nhờ canonical order + staging pin), nhưng một edit
có thể bị drop (`unresolved`, `anchor_shifted`, `syntax_error`). Vì vậy fitness
chỉ được chấm sau `render_checked()`; một genome 5 edit bị drop còn 2 mà vẫn
chấm điểm là số liệu sai. Chọn lọc/mutate trên genotype, đo trên phenotype.

### 11.2 GA/LLM chọn *candidate*, không chọn operator trần

Ba tầng không được lẫn:

| tầng | là gì | ai thao tác |
|---|---|---|
| operator (27) | từ vựng phép biến đổi, cố định trong một run | LLM `EXTEND` mới thêm op |
| candidate | một `Edit` cụ thể = `(op, anchor, params)`; toàn corpus hiện có **5.391**, `g1_01` có **216** | GA/LLM `USE` chọn |
| genome | tập ≤12 candidate + build flags | GA mutate/crossover, LLM đề xuất |

Cùng một op ở vị trí khác nhau cho kết quả rất khác, nên action nguyên tử là
`Edit`, không phải `op`. `registry.candidates(program)` chính là action space
mà **cả GA lẫn LLM `USE`** nhìn thấy — cùng danh sách, cùng anchor, cùng params
mặc định. `matrix --strategy first` chỉ đo candidate 0 mỗi op/mẫu, nên nó trả
lời "operator có với tới được corpus không" (reachability), **không** phải
"per-site yield".

### 11.3 Vì sao không có mũi tên từ `.c` quay lại genome

```
Genome ──render(original.c)──▶ mutant.c ──gcc──▶ mutant.exe
   ▲                                                 │
   └──────────── không có đường quay lại ─────────────┘
```

`render()` chỉ đọc index, áp text edit lên một biến cục bộ, rồi re-parse; nó
không sửa `Edit`/`Genome` (frozen dataclass) và không ghi offset đã resolve
ngược vào genome. Nhờ vậy:

* **tái lập**: cùng genome + `original.c` ⇒ cùng byte, bất kể lịch sử chạy;
* **ablation/C3**: bỏ một edit khỏi genome rồi render lại là đo được đóng góp,
  không cần "undo" một phép biến đổi;
* **crossover**: trộn hai genome là splice hai tập edit (trộn hai file `.c` thì
  không định nghĩa được);
* **anchor luôn mới**: mỗi bước resolve trên index hiện tại; hết chỗ thì drop
  và báo, không sửa bừa;
* **audit**: `original.c + genome.json` mô tả đầy đủ artifact, không hidden
  state.

### 11.4 `accepts_fn` và `apply_fn`

* `accepts_fn(program, node) -> bool` — vị từ **chỉ đọc**: node này có phải
  target hợp lệ? Được `registry.candidates()` gọi để liệt kê action space.
  `None` nghĩa là mọi node thuộc `anchor_kinds` đều được nhận.
* `apply_fn(program, node, params) -> [(start, end, text)] | None` — phép biến
  đổi thật. `Operator.apply()` bọc `try/except`, nên op lỗi **không bao giờ**
  giết run; sau đó `apply_edit()` mới kiểm overlap, áp text và chạy clang.

Tách hai hàm vì liệt kê phải rẻ/an toàn, còn mutation phải đi qua một cửa duy
nhất để mọi chiến lược được đo trên cùng không gian.

### 11.5 Δsize và histogram L1

Công thức ở §8 (bảng cột). Điểm cần nhớ: `Δsize` chỉ nói binary to/nhỏ hơn bao
nhiêu; `histogram_l1` đo **hình dạng** phân bố byte sau khi chuẩn hoá theo độ
dài, nên strip 223 KB không bị đếm thành "dịch chuyển histogram" khổng lồ. Hai
metric này là **proxy tĩnh**, dùng để chứng minh toán tử có tác dụng thật và để
attribution; chúng không thay thế Δ detection.

### 11.6 `registry.snapshot()` để làm gì

`snapshot()` trả dict JSON-safe `{count, operators:[{id,version,level,tier,
targets,anchor_kinds,preconditions,needs_helpers,params_schema}]}`. Nó là
**provenance**, không phải cơ chế restore (không chứa `apply_fn`). Dùng để:

* ghi kèm run để biết đúng pool/version nào tạo ra kết quả;
* so hai lần chạy để phát hiện pool bị đổi (bump version, thêm op LLM);
* tách "kết quả đo pool v1" khỏi "kết quả đo pool v2" thay vì trộn.

`matrix.json` ghi dạng gọn hơn (`pool: {op_id: version}`) cùng `toolchain` và
`shared_hash`. Nếu cần manifest đầy đủ cho C2/GA:

```python
manifest = {
    "pool": registry.snapshot(),
    "toolchain": toolchain_version(),
    "shared_hash": shared_fingerprint(),
    "seed": seed,
}
```

### 11.7 Phạm vi bằng chứng của v1

* **Đã đo**: 945 cell static (apply/build/yield/Δ PE), tất định byte, negative
  control 0 yield, anchor/genome correctness, **80 unit test**.
* **Chưa đo**: C1 trong guest (VM tắt), Δ detection (thiếu EMBER/MalConv
  weights), CAPE/Defender. Vì vậy trong báo cáo phải viết "operator pool đã
  được kiểm chứng ở mức **static/PE**", không phải "đã bypass detector".
* Benchmark static đã ghi nhận (`clamav,ember,malconv`) là **static-only**;
  đừng trộn với kết quả dynamic khi chưa chạy CAPE.
