# Báo cáo tuần 2: Các baseline biến đổi mã nguồn C

## 1. Mindset chung

Mỗi baseline là một thuật toán riêng, nhưng đều giải quyết cùng một bài toán:

```text
File C ban đầu + Operator Pool
                 |
                 v
        Thuật toán của baseline
                 |
                 v
          Sinh các file C mới
                 |
                 v
      Biên dịch và đưa qua detector
                 |
                 v
          Chọn file C tốt nhất
```

Các baseline dùng chung:

- **File C:** chương trình ban đầu cần biến đổi.
- **Operator pool:** danh sách các phép biến đổi được phép sử dụng.
- **Tigress:** công cụ áp dụng operator lên file C.
- **Detector:** ClamAV hoặc EMBER dùng để đánh giá kết quả.

Điểm khác nhau giữa các baseline là **cách chọn và sắp xếp operator**.

Ba baseline đã triển khai và chạy thử là:

1. Heuristic.
2. GA-only.
3. Bandit.

## 2. Operator pool và seed

Operator pool hiện có ba phép biến đổi:

| Operator | Ý nghĩa đơn giản |
|---|---|
| `flatten` | Thay đổi cấu trúc luồng điều khiển |
| `encode_arithmetic` | Thay biểu thức số học bằng biểu thức tương đương |
| `split` | Chia nhỏ cấu trúc code |

Thuật toán không tự viết lại code. Nó chọn một hoặc nhiều operator, sau đó
Tigress nhận các operator đó để tạo ra file C mới.

### Seed là gì?

Seed là một con số dùng để cố định phần ngẫu nhiên của thuật toán.

GA và Bandit đều có các bước lựa chọn ngẫu nhiên. Nếu chạy lại với cùng file C,
cùng operator pool và cùng seed, chẳng hạn `42`, ta có thể tái hiện lại chuỗi lựa
chọn của lần chạy trước.

```text
Cùng input + cùng operator pool + cùng seed
                    |
                    v
             Kết quả có thể lặp lại
```

Seed không phải operator và không phải điểm detector. Nó chỉ phục vụ việc tái
lập thí nghiệm.

## 3. Baseline Heuristic

### Bản chất

Heuristic luôn sử dụng một chuỗi operator đã được quy định trước. Nó không học
từ detector và không thay đổi chiến lược trong lúc chạy.

Chuỗi hiện tại là:

```text
flatten → encode_arithmetic → split
```

### Luồng chạy

```text
input.c
   |
   v
flatten
   |
   v
encode_arithmetic
   |
   v
split
   |
   v
final.c
   |
   v
Biên dịch và detector đánh giá
```

Output chính là `final.c`. Hệ thống cũng lưu file C sau từng operator để có thể
quan sát quá trình biến đổi.

### Trạng thái

Heuristic đã chạy được trên `local_exec.c`. File C mới được tạo và biên dịch
thành công, nhưng EMBER vẫn phát hiện. Chuỗi operator hiện tại cũng làm kích
thước source tăng rất lớn.

## 4. Baseline GA-only

### Bản chất

GA-only sử dụng Genetic Algorithm. Nó tạo ra nhiều chuỗi operator khác nhau và
coi mỗi chuỗi là một cá thể trong quần thể.

Ví dụ:

```text
Cá thể A: split → flatten
Cá thể B: flatten → encode_arithmetic → split
Cá thể C: split → split → encode_arithmetic
```

Mỗi cá thể tạo ra một file C riêng. Detector chấm điểm các file này. Các cá thể
có kết quả tốt được ưu tiên giữ lại để tạo thế hệ tiếp theo.

Các kỹ thuật chính của GA:

- **Selection:** chọn các cá thể tốt.
- **Crossover:** ghép operator của hai cá thể cha mẹ.
- **Mutation:** thay ngẫu nhiên một operator.
- **Generation:** tạo và đánh giá một quần thể mới.

### Luồng chạy

```text
File C + Operator Pool
          |
          v
Sinh nhiều chuỗi operator
          |
          v
Sinh nhiều candidate.c
          |
          v
Detector chấm fitness
          |
          v
Chọn các candidate tốt
          |
          v
Crossover + Mutation
          |
          v
Tạo thế hệ mới và lặp lại
          |
          v
Chọn candidate tốt nhất thành best.c
```

Output chính là `best.c`, tức file C có fitness tốt nhất trong các candidate đã
thử.

### Trạng thái

GA-only đã chạy được trên `local_exec.c`, tạo nhiều thế hệ và chọn được chuỗi tốt
nhất trong lần thử:

```text
split → split → encode_arithmetic → flatten
```

`best.c` vẫn bị ClamAV và EMBER phát hiện. Kết quả này cho thấy vòng tiến hóa đã
hoạt động, chưa cho thấy GA bypass detector thành công.

## 5. Baseline Bandit

### Bản chất

Bandit xem mỗi operator như một lựa chọn riêng, còn gọi là một arm:

```text
Arm 1: flatten
Arm 2: encode_arithmetic
Arm 3: split
```

Thuật toán thử các operator và ghi nhớ operator nào thường tạo kết quả tốt. Các
operator có lịch sử tốt sẽ được ưu tiên hơn trong những lượt sau.

Bandit không có quần thể, crossover hoặc mutation. Nó xây dựng chuỗi operator
từng bước một.

### Luồng chạy

```text
File C + Operator Pool
          |
          v
Chọn một operator
          |
          v
Nối vào chuỗi hiện tại
          |
          v
Sinh candidate.c
          |
          v
Detector đánh giá
          |
    +-----+------+
    |            |
   Tốt         Không tốt
    |            |
    +-----+------+
          |
          v
Cập nhật mức ưu tiên của operator
          |
          v
Lặp lại cho đến khi hết số lượt thử
```

Nếu tìm được một chuỗi bypass detector, Bandit chạy thêm bước **minimizer**. Nó
thử bỏ từng operator để tìm chuỗi ngắn hơn nhưng vẫn giữ được kết quả.

Output chính là `best.c`. Nếu đã bypass và rút gọn thành công thì output quan
trọng nhất là `minimized.c`.

### Trạng thái

Bandit đã chạy đủ 32 lượt trên `local_exec.c` với EMBER làm detector mục tiêu.
Thuật toán đã tạo và đánh giá các candidate, nhưng chưa candidate nào bypass
EMBER. Vì vậy minimizer chưa tạo ra `minimized.c`.

## 6. So sánh ba baseline

| Baseline | Cách chọn operator | Có học từ detector? | Output chính |
|---|---|---|---|
| Heuristic | Chạy chuỗi cố định | Không | `final.c` |
| GA-only | Tiến hóa nhiều chuỗi operator | Có, qua fitness | `best.c` |
| Bandit | Thử và học chất lượng từng operator | Có, qua thành công/thất bại | `best.c` hoặc `minimized.c` |

Có thể hiểu ngắn gọn như sau:

```text
Heuristic: "Tôi luôn chạy A → B → C."

GA-only:   "Tôi tạo nhiều chuỗi, cho chúng cạnh tranh và lai ghép để tìm
            chuỗi tốt nhất."

Bandit:    "Tôi thử từng operator, ghi nhớ operator nào hiệu quả rồi ưu tiên
            nó trong các lượt sau."
```

## 7. Kết quả của tuần này

Đã hoàn thành luồng chung:

```text
File C
  → thuật toán chọn operator
  → Tigress sinh file C mới
  → biên dịch thành PE Windows
  → ClamAV/EMBER đánh giá
  → baseline chọn file C tốt nhất
```

Cả Heuristic, GA-only và Bandit đều đã sinh được file C mới và nhận được phản
hồi từ detector. Tuy nhiên, các candidate hiện tại vẫn bị phát hiện. Vì vậy kết
quả của tuần này xác nhận ba baseline đã vận hành, chưa xác nhận bypass thành
công.

Single-Agent hiện mới ở giai đoạn nghiên cứu paper và source tham khảo, chưa
được tính là baseline đã triển khai.
