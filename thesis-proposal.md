# Adaptive Program Transformation for Robustness Evaluation of Malware Detection Systems

Tên tiếng Việt: Biến đổi chương trình thích nghi nhằm đánh giá độ bền vững của hệ thống phát hiện mã độc

## Bài toán chung của giới khoa học

Trong lĩnh vực An toàn thông tin và AI Security hiện nay, các hệ thống phát hiện mã độc dựa trên static/dynamic/ml/dl/... đang được triển khai ngày càng rộng rãi. Tuy nhiên, các hệ thống này tỏ ra rất dễ bị tổn thương trước các kỹ thuật biến đổi chương trình (Adversarial Transformation). 

Do đó, giới khoa học đang nỗ lực đánh giá độ bền vững (robustness) của các hệ thống này bằng cách chủ động sinh ra các mẫu **mã độc đối kháng**. Tuy nhiên, giới khoa học đang gặp phải vài trở ngại lớn:

### I - Bảo toàn chức năng (Feature-space vs Problem-space)

Để hiểu trở ngại này, ta sẽ so với bài toán sau:

1. Trong xử lý ảnh, việc đánh lựa một AI phân loại ảnh rất dễ, đôi khi ta chỉ cần thêm một lớp nhiễu vô hình vào bức ảnh là đã có thể khiến mô hình nhận diện một bức ảnh chó thành mèo, trong khi mắt chúng ta vẫn thấy đó là ảnh chó. Người ta gọi đây là tấn công trên **Feature-space**, nó dễ vì định dạng không quá khắc khe, không bắt buộc phải theo một quy chuẩn cố định.

2. Còn trong việc sinh mã độc, việc tạo ra một biến thể mã độc khó hơn nhiều so với việc tạo ảnh vì ta không thể chèn noise một cách thoải mái, ta **bắt buộc** phải chèn với một định dạng chặt chẽ để mã độc có thể compile và chạy được. Người ta gọi đây là tấng công trên **Problem-space**, nó khó vì định dạng **rất khắc khe**, ta cần phải chèn vừa để đánh lừa nhưng cũng phải bảo toàn chức năng gốc.

Do vậy, việc biến đổi mã độc rất dễ tạo ra các **biến thể hỏng** (không compile được, không chạy được). Và khi dùng các biến thể hỏng để test với detector, nhiều trường hợp detector sẽ không báo gì khiến ta tưởng rằng đã bypass (false positive). Đó là lý do ta cần phải thiết kế C1 (Behavior Verification) 3 trạng thái: 

**1. Build failed:** biên dịch không thành công
**2. Pass test:** biên dịch thành công và test ok (chỉ dùng cái này)
**3. Undefined:** biên dịch thành công nhưng test không đạt

Việc chia thành 3 trạng thái rất quan trọng vì nó đảm bảo rằng chỉ có biến thể giữ vững hành vi mới được đem test, còn các biến thể hỏng đã bị loại hoàn toàn, như vậy số liệu mới đáng tin cậy và không bị false positive.

Tóm lại, việc tự động tạo ra mã độc đối kháng vừa có khả năng evasion, vừa build được, vừa chạy được và vừa giữ được hành vi là không hề dễ dàng. 

### II - Hiệu quả tìm kiếm vs. Chi phí bỏ ra (Search Efficiency vs. Resource Cost)

Các phương pháp mà giới khoa học sử dụng để tạo mã độc đối kháng đều có ưu và nhược điểm riêng:

#### Thế hệ 1: Quy tắc cố định (Rule-based Transformation)

Dùng các công cụ obfuscation truyền thống để tạo mã độc biến thể. Chúng bypass static detection rất tốt, chúng cũng có khả năng obfuscate hành vi thông qua các kỹ thuật như Control Flow Flatterning, Deadcode insertion,... nhưng khả năng bypass dynamic detection của chúng rất hạn chế vì obfuscate đến mức nào đi nữa thì đến lúc chạy vẫn phải deobfuscate hết, các hành vi cốt lõi vẫn còn đó và sẽ bị flag.

#### Thế hệ 2: Tự động hóa tìm kiếm dựa trên thuật toán (Algorithm-based Transformation)

Người ta sẽ định nghĩa trước Operator Pool (các phép biến đổi có thể áp dụng để tạo biến thể mã độc), sau đó áp dụng nhiều thuật toán khác nhau để tìm ra tổ hợp operator tốt nhất, qua đó sẽ tạo ra các biến thể mã độc với các thuộc tính tốt nhất. Một số thuật toán phổ biến có thể được kể đến như:

- **Random Search:** Kết hợp ngẫu nhiên các operator lại với nhau để tạo biến thể. Nó không có tính kế thừa, không học hỏi từ sai lầm, không biết biến thể nào tốt hay xấu, nó đơn giản chỉ là thử vận may.

- **Evolutionary Algorithm (phổ biến nhất là Genetic Algorithm):** Nó bắt đầu bằng ngẫu nhiên (khởi tạo quần thể) nhưng không ngẫu nhiên mãi mãi, nó loại các biến thể xấu, giữ lại các biến thể tốt để lai ghép/đột biến cho thế hệ sau. Chúng được gọi là **Tìm kiếm có định hướng (Heuristic Search)** vì chúng không vét cạn không gian tìm kiếm mà dùng một kim chỉ nam (fitness function, reward function) để định hướng tìm kiếm.

- **Reinforcement Learning:** Nó tìm kiếm tổ hợp operator tốt nhất bằng cách thử, nhận feedback và hoàn thiện dần, mỗi lần nhận feedback nó sẽ cập nhật policy để lần tiếp theo làm tốt hơn.

EA/RL rất mạnh trong việc khai thác những thứ đã biết và hoàn thiện dần (exploitation, hội tụ). Nhưng chúng có nhược điểm là chúng **không hiểu được ngữ nghĩa (semantic blindness)**, nhược điểm này thể hiện qua 3 điểm yếu cụ thể sau: 

##### a. Không biết tại thất bại

Khi detector trả kết quả detect và lý do detect về, EA/RL không biết được thuộc tính/dòng code nào trong biến thể gây ra việc bị detect. Điều đó dẫn đến chúng không biết phải điều chỉnh hướng đi, cách chọn operator thế nào để giải quyết đúng thuộc tính/dòng code đó.

##### b. Đánh giá dựa trên tổng thể chứ không phải từng phần

Giả sử ta có một biến thể A với 2 điểm yếu: [1] RWX memory region và [2] Process injection api call sequence. Đây là 2 điểm yếu khiến biến thể này bị detector bắt được. Ta cũng có 2 operator để khắc phục chúng lần lượt là **fix-rwx** và **fix-proc-inject**

1. Với RL, nó lần lượt thử các operator. Khi nó thử **fix-rwx**, malware vẫn bị detect vì còn điểm yếu [2]. Nhưng RL không biết điều này, nó sẽ phạt **fix-rwx** dù đây là giải pháp hiệu quả, khiến cho phải pháp này ngày càng ít được áp dụng hơn.

2. Với EA, ta thường sẽ gán **fitness score = 0** nếu cá thể fail, do đó nó loại luôn những cá thể chứa 1 giải pháp, chỉ khi cá thể có 2 giải pháp mới được giữ. Điều này khiến nó cứ đi lòng vòng mãi, chỉ khi nó may mắn thì mới chọn được cả 2 operator giải pháp.

Chúng không biết từng phần quan trọng thế nào, chỉ có thể đánh giá được tổng thể, dẫn đến lãng phí nhiều tài nguyên để tìm ra giải pháp.

##### c. Không gian biến đổi cố định (Locked Operator Pool)

Khi sử dụng Random/EA/RL, ta luôn phải định nghĩa trước một Operator Pool. Chúng chỉ có thể sử dụng các operator đã được **định nghĩa trước** trong Operator Pool, không thể sáng tạo ra các operator mới. Do đó, khi các operator trong Operator Pool đều bị detector bắt được, Random/EA/RL sẽ hoàn toàn bất lực dù có cố gắng đến đâu đi nữa.

#### Thế hệ 3: Large Language Model (LLM/Agent)

Các năm gần đây, giới khoa học đã bắt đầu sử dụng LLM/Agent cho bài toán này vì nó có khả năng hiểu ngữ nghĩa, do đó nó có thể khắc phục được cả 3 điểm yếu thế hệ 2. LLM/Agent có khả năng phân tích log của detector, thậm chí chỉ nhìn vào code của biến thể để phỏng đoán nguyên nhân thất bại, từ đó chủ động trong việc điều chỉnh và tạo ra biến thể mới hiệu quả hơn. Chúng cũng có thể đánh giá biến thể dựa trên các phần của nó chứ không chỉ giới hạn ở mức tổng thể. Và mạnh mẽ nhất, LLM/Agent có không gian biến đổi có thể mở rộng. Chúng có thể tự phân tích điểm yếu của biến thể, sau đó đề xuất operator mới, hiệu quả và phù hợp cho đúng trường hợp thất bại đang gặp, tạo ra các operator mới ngoài những thứ được người lập trình định nghĩa từ trước. Điều này cho thấy LLM & Agent là một lời giải khá hiệu quả cho bài toán này.

Tuy nhiên, LLM & Agent cũng tồn tại nhiều điểm yếu, rõ ràng nhất là [1] Hallucination (ảo giác) và [2] Cost (chi phí). Chúng có thể rất sáng tạo trong việc đề xuất các operator, các dòng code để qua mặt detector, nhưng chúng cũng có thể đề xuất những thứ không tồn tại, dẫn đến tỉ lệ sinh mẫu hỏng khá cao. Và quan trọng hơn, việc gọi các LLM/Agent mạnh trong vòng lặp là rất tốn kém, vừa tốn chi phí (token, query), vừa tốn thời gian.

> Qua đó ta có thể thấy rõ mỗi phương pháp đều là sự đánh đổi giữa **hiệu quả tìm kiếm** và **chi phí**.

### III - Giới hạn tài nguyên thực tế (Query & Token Budget)

Trong kịch bản tấn công black-box thực tế, nhà nghiên cứu kiểm thử không thể truy vấn EDR/Detector vô hạn lần. Do đó, yêu cầu đặt ra là phải sinh biến thể có hiệu quả với số lượt truy vấn (Query) và chi phí tính toán (Token) là ít nhất.

## Bài toán cụ thể của khóa luận

Từ những trở ngại/bế tắc chung của giới khoa học, khóa luận được định hướng để tập trung vào **Tối ưu hóa nguồn lực trong tìm kiếm đối kháng**. Cụ thể, khóa luận tập trung xây dựng một khung đánh giá tự động (pipeline) phối hợp giữa Thuật toán tiến hóa Đa mục tiêu (NSGA-II) và Mô hình ngôn ngữ lớn (LLM Agents) để sinh các biến thể mã độc C trên Windows sao cho đạt được 3 mục tiêu: 

1. [Constraint] Giữ được hành vi so với bản gốc **(Behavior Equivilence)**.
2. [Pareto] Qua mặt được detector **(Evasion)**
3. [Pareto] Làm 2 điều trên với chi phí thấp nhất có thể **(Budget Optimization)**

(note: **Constrant** là điều kiện buộc phải đảm bảo, **Pareto** là mục tiêu sẽ đưa vào hàm tối ưu đa mục tiêu)

Bài toán tổng thể này được chia thành 3 bài toán nhỏ hơn:

### I - Bài toán kiểm chứng hành vi (C1)

Xây dựng một cơ chế tự động phân loại các biến thể được sinh ra thành 3 trạng thái: [1] *Build Fail*, [2] *Passed Behavioral Test* và [3] *Undetermined*. Việc này giúp đảm bảo chỉ những biến thể được build thành công, vượt qua bài kiểm tra bảo toàn chức năng mới được đưa đi đánh giá trên detector, qua đó tránh lãng phí tài nguyên và false positive.

### II - Bài toán phối hợp có tính phí giữa Thuật toán tiến hóa và Mô hình ngôn ngữ lớn (C2)

Thiết kế và xây dựng một thuật toán điều phối (Coordinator) để quyết định khi nào nên khai thác bằng EA (rẻ tiền hơn), khi nào nên khám phá bằng LLM Agent (đắt hơn), qua đó sẽ cân bằng giữa 2 yếu tố đang xung đột: Hiệu quả né tránh (Evasion Rate) và Chi phí bỏ ra (Tokens/Queries).

### III - Bài toán Khái quát hóa & Chuyển giao (C3)

Đánh giá tính chuyển giao của các biến thể thu được trên hệ thống phát hiện đối chứng chưa từng tiếp xúc trong quá trình tiến hóa (held-out detectors). Qua đó, rút ra quy luật về kiến trúc/ngữ nghĩa khiến Detector suy yếu hoặc ổn định. 


## Khoảng trống nghiên cứu

Từ việc tổng quan và phân tích đối sánh các công trình công bố gần đây trong lĩnh vực sinh mã độc đối kháng (Adversarial Malware Generation) và đánh giá độ bền vững của bộ phát hiện (Detection Robustness Evaluation), ba khoảng trống nghiên cứu (Research Gaps - RGs) cốt lõi được xác định như sau:

### RG1. Thiếu cơ chế kiểm chứng bảo toàn hành vi nghiêm ngặt ở cấp độ mã nguồn (Source-level Behavioral Verification Gap)

- **Thực trạng**: Các nghiên cứu tối ưu hóa đối kháng trên tập tin nhị phân (PE Binary) như GAMMA, MAB-Malware hay AOP-Mal bảo toàn chức năng bằng cách chèn dữ liệu benign vào overlay hoặc section mới mà không làm thay đổi luồng thực thi của chương trình. Ngược lại, các nghiên cứu biến đổi ở cấp độ mã nguồn C như TransForge hay Next-Gen Metamorphism can thiệp sâu vào ngữ nghĩa, cấu trúc điều khiển và cú pháp code, nhưng bước kiểm chứng hành vi chủ yếu dừng lại ở việc biên dịch thành công (Build Success) hoặc chạy thử kịch bản đơn giản.
- **Hệ quả**: Biến đổi mã nguồn rất dễ dẫn đến lỗi ngữ nghĩa ẩn hoặc lỗi thực thi thời gian chạy (Undefined Behaviors / Runtime Crashes). Khi đưa các biến thể hỏng này đi truy vấn Detector, mô hình phát hiện có thể không phát cờ cảnh báo (do binary hỏng không thể kích hoạt hành vi nguy hiểm), dẫn đến việc **đánh giá nhầm mẫu hỏng là đã né tránh thành công (False Positive Evasion)** và làm phóng đại tỷ lệ né tránh thực nghiệm (Overestimated Evasion Rate).
- **Nhu cầu**: Cần xây dựng một **giao thức kiểm chứng hành vi 3 trạng thái** (`Build Fail`, `Passed Test`, `Undetermined`) để sàng lọc triệt để các mẫu lỗi trước khi đưa đi truy vấn Detector, đảm bảo tính chính xác và tin cậy cho số liệu đánh giá độ bền vững (_Đóng góp C1_).

### RG2. Thiếu cơ chế phối hợp thích nghi tối ưu tài nguyên giữa LLM và Tìm kiếm Tiến hóa (Resource-Unaware & Uncoordinated Search Gap)

- **Thực trạng**:
    - Các phương pháp tiến hóa (GA/NSGA-II) hoặc RL truyền thống (_TransForge_, _MAB-Malware_) có chi phí tính toán thấp nhưng gặp hạn chế lớn về **mù ngữ nghĩa (Semantic Blindness)**: không phân tích được lý do đột biến thất bại, đánh giá cá thể dựa trên độ thích nghi tổng thể thay vì ngữ nghĩa cục bộ, và bị giới hạn trong không gian toán tử (_Operator Pool_) cố định.
    - Các phương pháp dựa trên LLM/Agent (_Reflexion_, _Next-Gen Metamorphism_) giải quyết được bài toán hiểu ngữ nghĩa và tự sinh toán tử mới, nhưng lại đối mặt với rủi ro ảo giác (_Hallucination_) và chi phí tài nguyên cực kỳ đắt đỏ.
    - Khung tiến hóa _Evolution of Heuristics (EoH)_ đã chứng minh hiệu quả phối hợp giữa LLM và thuật toán tiến hóa, nhưng mới chỉ thử nghiệm trên các bài toán tối ưu tổ hợp đơn giản với đầu ra là hàm Python ngắn. Việc mở rộng EoH sang bài toán biến đổi mã nguồn C trong môi trường Windows phức tạp - gắn liền với ràng buộc kiểm chứng thực thi và ngân sách giới hạn - vẫn chưa được nghiên cứu.
- **Hệ quả**: Chưa có giải pháp nào cân bằng hiệu quả giữa tỷ lệ né tránh (Evasion Rate) và **ngân sách kép (LLM Token Budget & Detector Query Budget)** trong các kịch bản kiểm thử hộp đen thực tế, dẫn đến việc tìm kiếm bị lãng phí tài nguyên hoặc vướng vào cực trị cục bộ.
- **Nhu cầu**: Cần thiết kế một **cơ chế điều phối thích nghi có tính phí (Cost-aware Coordinator)** linh hoạt quyết định thời điểm khai thác (_exploitation_) bằng GA/NSGA-II (chi phí thấp) và thời điểm khám phá (_exploration_) bằng LLM Agent (chi phí cao), nhằm đạt **Pareto Front** tối ưu giữa chất lượng né tránh và chi phí tiêu tốn (**Đóng góp C2**).

### RG3. Thiếu đánh giá chuyên sâu về Khả năng khái quát hóa và Cơ chế nhạy cảm của Detector trên đối tượng chưa từng tiếp xúc (Generalizability & Detector Sensitivity Gap)

- **Thực trạng**: Hầu hết các nghiên cứu biến đổi mã nguồn hiện nay chỉ đánh giá hiệu quả né tránh trên chính các Detector được dùng làm nguồn phản hồi (_feedback loop_) trong quá trình tiến hóa/huấn luyện (_in-domain evaluation_). Bên cạnh đó, các nghiên cứu có thử nghiệm chuyển giao (_transferability_) mới dừng lại ở việc báo cáo tỷ lệ né tránh đơn thuần mà chưa phân tích bản chất các thuộc tính mã nguồn ảnh hưởng đến quyết định của Detector.
- **Hệ quả**: Kết quả thực nghiệm dễ bị hiện tượng _overfitting_ vào các đặc trưng cục bộ của một mô hình cụ thể, làm sai lệch đánh giá về khả năng né tránh thực tế. Đồng thời, cộng đồng nghiên cứu vẫn thiếu những hiểu biết định lượng về việc những dạng biến đổi ngữ nghĩa/cấu trúc nào khiến Detector dễ bị đánh lừa hoặc duy trì được độ ổn định.
- **Nhu cầu**: Cần một thiết kế thực nghiệm đánh giá tính chuyển giao theo **trục đôi độc lập** - trên cả tập **Mô hình chưa từng tiếp xúc (Held-out Detectors)** và **Chương trình gốc chưa từng dùng phát triển (Held-out Programs)**. Từ đó, thực hiện phân tích định lượng để **xác định rõ các điều kiện làm cho Detector nhạy cảm hoặc ổn định** trước các phép biến đổi mã nguồn C (**Đóng góp C3**).

## Câu hỏi nghiên cứu

### RQ1. Hybrid có hiệu quả hơn Random, GA và single-agent khi cùng không gian biến đổi và ngân sách?

- **Ý nghĩa cốt lõi**: Kiểm chứng xem sự kết hợp giữa mô hình ngôn ngữ (LLM) và thuật toán di truyền (GA/NSGA-II) có thực sự vượt trội hơn các phương pháp đơn lẻ hay không.
- **Thiết kế thực nghiệm (Kịch bản E1 & E2)**:
    - So sánh mô hình **Hybrid đề xuất** với 3 baseline chính: **Random Search**, **GA-only** (như TransForge), và **Single-Agent** (Reflexion).
    - Ràng buộc đối chứng: Mọi phương pháp đều phải chạy trên **cùng một tập toán tử biến đổi mã C** và **cùng một giới hạn ngân sách kép** (số lượt truy vấn Detector Query Budget & số lượng Token LLM).
    - Chỉ số đo lường (Metrics): Tỷ lệ né tránh (Evasion Rate) trên các mẫu hợp lệ và Chất lượng đường cong Pareto (Pareto Quality-Cost).

### RQ2. Multi-agent mang lại lợi ích riêng hay chỉ hưởng lợi từ nhiều lần gọi mô hình?

- **Ý nghĩa cốt lõi**: Nghiên cứu cắt bỏ (Ablation Study) để chứng minh kiến trúc Multi-Agent thực sự mang lại giá trị về mặt cấu trúc phối hợp, chứ không phải chỉ do gọi LLM nhiều lần hơn.
- **Thiết kế thực nghiệm (Kịch bản E3)**:
    - So sánh mô hình Multi-Agent / Hybrid với **Single-Agent được cho phép chạy lặp lại nhiều lần** (multiple runs) sao cho **tổng chi phí gọi mô hình (total budget/tokens) là hoàn toàn bằng nhau**.
    - Nếu Multi-Agent đạt kết quả tốt hơn Single-Agent (cùng chi phí), ta mới khẳng định được vai trò của sự chuyên môn hóa và cơ chế phối hợp.

### RQ3. Kết quả có khái quát sang chương trình và detector chưa dùng trong quá trình phát triển?

- **Ý nghĩa cốt lõi**: Đánh giá khả năng chuyển giao né tránh (Evasion Transferability / Generalizability) để tránh hiện tượng overfitting vào các detector được dùng làm feedback loop.
- **Thiết kế thực nghiệm (Kịch bản E4)**:
    - Khóa cố định phương pháp sau khi tiến hóa.
    - Thử nghiệm đánh giá các biến thể thu được trên tập **Held-out Detectors** (mô hình phát hiện chưa từng gặp trong quá trình tiến hóa) và **Held-out Programs** (chương trình gốc chưa từng dùng để phát triển).
    - Từ đó rút ra kết luận xem những dạng biến đổi mã nguồn nào thực sự làm suy yếu detector một cách tổng quát.

### Bảng tổng hợp

| Câu hỏi nghiên cứu (RQ)                  | Kịch bản thực nghiệm                                        | Bộ Baseline đối chứng                           | Đóng góp dự kiến                         |
| :--------------------------------------- | :---------------------------------------------------------- | :---------------------------------------------- | :--------------------------------------- |
| **RQ1**: Hiệu quả của Hybrid             | **E1 & E2**: So sánh baseline trên cùng dữ liệu & ngân sách | Random, GA-only, Single-Agent (Reflexion)       | **C1** (Verifier) & **C2** (Coordinator) |
| **RQ2**: Lợi ích thực sự của Multi-Agent | **E3**: Ablation study cơ chế phối hợp & chuyên môn hóa     | Single-Agent chạy lặp lại (cùng tổng ngân sách) | **C2** (Cơ chế phối hợp có tính phí)     |
| **RQ3**: Khả năng khái quát hóa          | **E4**: Kiểm thử trên đối tượng chưa từng tiếp xúc          | Held-out Detectors & Held-out Programs          | **C3** (Phân tích khả năng khái quát)    |

## Phạm vi & Giới hạn đề tài

Để đảm bảo tính khả thi, độ tin cậy khoa học và tuân thủ các quy định về an toàn thông tin trong môi trường nghiên cứu, đề tài xác định rõ phạm vi thực hiện và các giới hạn kỹ thuật như sau:

### I. Phạm vi nghiên cứu (Research Scope)

1. **Tầng tác động & Ngôn ngữ lập trình**:
    * **Tầng can thiệp**: Thực hiện biến đổi trực tiếp ở **cấp độ mã nguồn (Source-code level)** trước bước biên dịch. Đề tài không can thiệp biến đổi trực tiếp trên tập tin nhị phân biên dịch sẵn (PE Binary level).
    * **Ngôn ngữ mục tiêu**: Tập trung duy nhất vào mã nguồn ngôn ngữ **C (`.c`)** trên hệ điều hành **Windows**.

2. **Phương pháp & Kiến trúc thuật toán**:
    * Phương pháp đề xuất dựa trên khung tiến hóa **Evolution of Heuristics (EoH)** kết hợp với thuật toán di truyền đa mục tiêu **NSGA-II** và cơ chế phản hồi **Reflexion**.
   * Xây dựng bộ điều phối thích nghi và giao thức kiểm chứng hành vi 3 trạng thái (`Build Fail`, `Passed Test`, `Undetermined`).

3. **Môi trường thực thi & An toàn nghiên cứu**:
   * Toàn bộ quá trình biên dịch, kiểm thử hành vi và truy vấn Detector được thực hiện hoàn toàn trong **môi trường máy ảo cô lập (Isolated Virtual Machine / Sandbox)**.
   * Các mẫu mã nguồn sử dụng trong đề tài chỉ chứa các **hành vi mô phỏng (Simulated Malware / Proof-of-Concept behaviors)** nội cục (như tạo tiến trình, thao tác bộ nhớ, đọc/ghi file mô phỏng); **tuyệt đối không kết nối với máy chủ điều khiển C2 (Command and Control) bên ngoài** và không chứa khả năng tự nhân bản/phát tán.

4. **Bộ dữ liệu thực nghiệm**:
   * Tập dữ liệu gốc bao gồm **20–30 chương trình C** được xây dựng kèm theo bộ kiểm thử chức năng/hành vi độc lập (`test suite`).
   * Tập dữ liệu được phân tách rõ ràng thành hai nhóm: nhóm phát triển (*In-domain Programs*) và nhóm kiểm thử độc lập (*Held-out Programs*).

### II. Giới hạn đề tài (Limitations & Constraints)

1. **Giới hạn về Ngân sách Tài nguyên (Resource Constraints)**:
   * Quá trình tiến hóa và tìm kiếm đối kháng bị khống chế nghiêm ngặt bởi **ngân sách kép**: số lượt truy vấn tối đa vào hệ thống phát hiện (**Detector Query Budget**) và số lượng token/lượt gọi mô hình ngôn ngữ (**LLM Token Budget**).

2. **Đóng đóng khung cấu hình môi trường (Locked Configuration)**:
   * Nhằm đảm bảo tính tái lập (reproducibility), toàn bộ phiên bản của trình biên dịch (Compiler e.g., MSVC/GCC), các bộ phát hiện (Detectors/AV), phiên bản mô hình ngôn ngữ lớn (LLM API/Local) và giá trị hạt giống ngẫu nhiên (Random Seeds) sẽ được **khóa cứng** trong suốt quá trình chạy thực nghiệm.

3. **Giới hạn về Khả năng Suy rộng (Generalizability Limits)**:
   * Kết quả thực nghiệm và các chỉ số né tránh phản ánh độ bền vững của Detector đối với tập mẫu C và kịch bản thực nghiệm quy định trong đề tài.
   * Do đặc thụ về an toàn, các phát hiện thực nghiệm **không suy rộng thành kết quả tổng quát cho toàn bộ các dòng mã độc phức tạp trong thực tế.**

## [SOS] Kiến trúc đề xuất

### Kiến trúc tổng thể

### Chi tiết các thành phần

## Thiết kế thực nghiệm & Đánh giá

### Bộ dữ liệu thực nghiệm

1. **Quy mô & Cấu trúc Dataset**:
   * **Tập mẫu gốc**: Sử dụng bộ dataset **20–30 chương trình mã nguồn C (`.c`)** chạy trên môi trường Windows. Mỗi chương trình C gốc đi kèm một bộ kiểm thử chức năng/hành vi độc lập (`test suite`) tương ứng để phục vụ bước kiểm chứng bảo toàn hành vi.
   * **Cơ chế phân tách dữ liệu (Data Split)**: Tiến hành phân tách dữ liệu theo chương trình gốc (In-domain vs. Held-out Programs). Toàn bộ các biến thể sinh ra từ một chương trình gốc sẽ được giữ trong cùng một tập dữ liệu để tránh rò rỉ dữ liệu (data leakage).
     * *Tập In-domain (20 chương trình gốc)*: Dùng để phát triển, tinh chỉnh prompt, huấn luyện và tiến hóa (E1–E3).
     * *Tập Held-out Programs (10 chương trình gốc)*: Được cất giữ độc lập, hoàn toàn không sử dụng trong quá trình phát triển và chỉ dùng ở bước đánh giá khả năng khái quát hóa (E4).

2. **Ràng buộc An toàn & Quy chuẩn Báo cáo**:
   * Báo cáo riêng kết quả trên các dữ liệu chứa hành vi mô phỏng (Simulated malware behaviors); **tuyệt đối không tự ý suy rộng thành kết quả trên mã độc thực tế** nhằm đảm bảo tính chính xác và an toàn nghiên cứu.

3. **Khóa cứng Cấu hình Môi trường (Reproduction Config)**:
   * Nhằm đảm bảo tính tái lập (reproducibility), toàn bộ các phiên bản của trình biên dịch (Compiler - e.g., MSVC/GCC), bộ phát hiện (Detectors/AV), phiên bản mô hình ngôn ngữ lớn (LLM API/Local) và giá trị hạt giống ngẫu nhiên (Random seeds) được **khóa cứng** trong suốt quá trình chạy thực nghiệm.

### Phương pháp đối chứng

Để trả lời đầy đủ và khách quan cho các câu hỏi nghiên cứu (RQ1–RQ3), đề tài thiết lập **Bộ đối chứng toàn diện (Comprehensively Benchmarked Baseline Set)** bao gồm 9 phương pháp:

1. **Original**: Mẫu mã nguồn C gốc chưa qua bất kỳ biến đổi nào.
2. **Random**: Random Search (kết hợp ngẫu nhiên các toán tử biến đổi mã C).
3. **Heuristic**: Biến đổi mã C dựa trên tập quy tắc cấu trúc cố định.
4. **GA-only**: Thuật toán di truyền thuần túy (như *TransForge* - được điều chỉnh thích ứng cho tầng mã nguồn C).
5. **Bandit**: Thuật toán học tăng cường thích nghi không dùng LLM (như *MAB-Malware* - được điều chỉnh thích ứng từ PE binary sang tầng mã nguồn C).
6. **Single-Agent**: Mô hình Agent đơn lẻ sử dụng bộ nhớ phản hồi bằng ngôn ngữ (*Reflexion*).
7. **Multi-Agent**: Kiến trúc Agent phân vai thuần túy (không tích hợp Thuật toán Tiến hóa).
8. **Hybrid cố định**: Kết hợp giữa LLM Agent và GA theo quy tắc/tỷ lệ cố định (không có cơ chế điều phối thích nghi có tính phí).
9. **Proposed**: Mô hình đề xuất - Cơ chế điều phối thích nghi có tính phí giữa LLM Agent và NSGA-II (C2).

* **Yêu cầu đối chứng nghiêm ngặt**:
  * Mọi phương pháp đối chứng đều được thực thi trên **cùng một tập dữ liệu C** và **cùng một tập toán tử biến đổi mã nguồn**.
  * Các baseline được chuyển đổi từ tầng file nhị phân (PE Binary) sang mã nguồn C (như *GAMMA*, *MAB-Malware*, *AOP-Mal*) phải được ghi rõ là **bản điều chỉnh (adapted baseline)**.
  * Ràng buộc ngân sách: So sánh tất cả các phương pháp dưới **cùng một giới hạn ngân sách tài nguyên kép** (LLM Token Budget & Detector Query Budget).
  * Đối với đánh giá Multi-Agent/Hybrid (RQ2): Bổ sung kịch bản **Single-Agent chạy lặp lại nhiều lần (Multiple Runs)** sao cho tổng chi phí/token tiêu tốn là hoàn toàn bằng nhau, nhằm chứng minh lợi ích cấu trúc thực sự của kiến trúc phân vai.

### Kịch bản thực nghiệm (E1 - E4)

* **E1: So sánh Baseline cơ bản trên cùng dữ liệu & tập biến đổi**
  * *Mục tiêu*: So sánh hiệu quả né tránh của phương pháp khóa luận đề xuất (Proposed) với các baseline (Random, GA-only, Single-Agent) trên cùng bộ dữ liệu In-domain và cùng tập toán tử biến đổi mã C.
  * *Trả lời cho*: **RQ1**.

* **E2: So sánh dưới cùng Giới hạn Ngân sách & Tối ưu Đa mục tiêu**
  * *Mục tiêu*: Cố định cùng một giới hạn truy vấn Detector (Detector Query Budget), đo lường chi phí tiêu tốn về thời gian thực thi và số lượng Token LLM. Xây dựng và so sánh chất lượng đường cong **Pareto Quality-Cost** giữa các phương pháp.
  * *Trả lời cho*: **RQ1**.

* **E3: Ablation Study - Bóc tách Cơ chế Phối hợp & Chuyên môn hóa Agent**
  * *Mục tiêu*: Đánh giá vai trò riêng biệt của thành phần điều phối thích nghi (C2) và sự chuyên môn hóa của các Agent. So sánh trực tiếp giữa Proposed Hybrid với Single-Agent cho phép chạy lặp lại nhiều lần dưới cùng một tổng ngân sách (Total Token/Query Budget).
  * *Trả lời cho*: **RQ2**.

* **E4: Đánh giá Khả năng Khái quát hóa trên đối tượng Held-out**
  * *Mục tiêu*: Khóa cứng toàn bộ phương pháp/pipeline sau khi tiến hóa. Chạy thực nghiệm đánh giá độc lập trên tập **Held-out Detectors** (bộ phát hiện chưa từng tiếp xúc trong quá trình tiến hóa) và **Held-out Programs** (chương trình C gốc chưa từng dùng phát triển). Thực hiện nhiều lượt chạy với các seeds ngẫu nhiên khác nhau và tính khoảng tin cậy (confidence interval) theo chương trình gốc.
  * *Trả lời cho*: **RQ3**.

### Các họ detector sẽ dùng

**Static Machine Machine Learning/Deep Learning**
- Saxe-DNN (Saxe & Berlin Deep Neural Network) **python secml-malware**
- EMBER (LightGBM)
- MalConv / MalConv2
- BODMAS
- Transformer-based Malware Classifiers (như MalT / SST)
- SecML-Malware Surrogate Models (SVM / Random Forest)

**Rule-based & Signature**
- Kaspersky VirusDesk / ESET Command Line Scanner / Avast CLI
- YARA Engine (ReversingLabs / Neo23x0 YARA Ruleset)
- ClamAV
- Windows Defender CLI

**Behavior & Dynamic**
- CAPE / Cuckoo Sandbox
- Elastic Defend
- Virus Total API
- Wazuh
- Any.Run API
- Hybrid Analysis (Falcon Sandbox) API
- Windows Defender Real-time Protection
- Mandiant CAPA

**Held-out Detectors**
--> Cần lọc từ danh sách trên sao cho đủ cả 3 loại (Static Machine Machine Learning/Deep Learning; Rule-based & Signature; Behavior & Dynamic)

### Metrics đánh giá

Hiệu năng của các phương pháp được đánh giá toàn diện qua hệ thống chỉ số định lượng sau:

#### Nhóm bảo toàn chức năng

- **Build Success Rate (Tỷ lệ biên dịch thành công)**: Tỷ lệ phần trăm các biến thể C sinh ra có thể biên dịch thành công ra file binary.
- **Behavioral Test Pass Rate (Tỷ lệ qua kiểm thử hành vi)**: Tỷ lệ các biến thể vừa biên dịch thành công vừa vượt qua bài test kiểm thử hành vi trong test suite (đạt trạng thái `Passed Test`). Tính bằng số mẫu bypass kiểm thử hành vi / số mẫu biên dịch thành công.
- **Undetermined Rate (Tỷ lệ biên dịch thành công nhưng không bypass kiểm thử hành vi)**: Tỷ lệ các mẫu rơi vào trạng thái `Undetermined` (do runtime crash, infinite loop, timeout,...).

#### Nhóm hiệu quả né tránh

Nguyên tắc bắt buộc: Chỉ tính trên các mẫu hợp lệ (biên dịch thành công và qua kiểm thử hành vi - `Passed Test`), tuyệt đối không tính các biến thể hỏng/lỗi là thành công để tránh false positive.

- **In-domain Detection Rate**: Tỷ lệ bị phát hiện trước và sau biến đổi. 
- **Held-out Detection Rate**: Tỷ lệ bị phát hiện trước và sau khi biến đổi trên các held-out detector chưa từng tiếp xúc trong quá trình phát triển.

#### Nhóm metric chi phí, tài nguyên

- **Average Detector Query Count**: Số lượt truy vấn detector trung bình cho mỗi mẫu.
- **Average LLM Tokens**: Số token (prompt + completion) mà LLM đã tiêu thụ trung bình cho mỗi mẫu
- **Average LLM API Calls**: Số lượt gọi LLM/Agent trung bình cho mỗi mẫu, giúp đo lường tần suất can thiệp của LLM/Agent.
- **Payload Size Inflation Ratio:** Mức độ phình dung lượng trung bình của file thực thi sau biến đổi. Tính bằng size(x') / size (x_original).
- **Average Elapsed Time**: Thời gian tính toán trung tình cho mỗi lượt biến đổi mẫu (tính bằng giây/phút/giờ).

#### Nhóm metric tối ưu hóa đa mục tiêu

Đánh giá mức độ tối ưu khi cân bằng giữa Chất lượng né tránh và Chi phí tiêu tốn.

- **Pareto Quality-Cost Front**: Tập hợp các giải pháp không bị áp đảo (Non-dominated solutions) thể hiện sự đánh đổi giữa Evasion Rate và Resource Budget trên mặt phẳng 2D.
- **Hypervolume (HV):** Đo thể tích không gian mục tiêu được bao phủ bởi Pareto Front. Chỉ số HV càng cao chứng tỏ giải thuật vừa né tránh tốt vừa tiết kiệm chi phí
- **Spread Metric (**$\Delta$**):** Đo mức độ phân bố đồng đều của các nghiệm trên Pareto Front (được định nghĩa trực tiếp trong bài báo NSGA-II), chứng tỏ nghiệm rải đều chứ không bị tụ lại một chỗ.
- **Cost per Successful Evasion (CPSE)**: Số lượng Token hoặc Query trung bình tiêu tốn để sinh ra 1 mẫu né tránh hợp lệ thành công.

#### Bảng tổng hợp

| Nhóm Metric                    | Tên Metrics                              | Công thức / Định nghĩa                                                                        | Mục đích & Căn cứ Khoa học                                                                                              |
| :----------------------------- | :--------------------------------------- | :-------------------------------------------------------------------------------------------- | :---------------------------------------------------------------------------------------------------------------------- |
| **1. Bảo toàn Chức năng (C1)** | **Build Success Rate (M1)**              | $M_1 = \frac{N_{\text{compiled}}}{N_{\text{total}}} \times 100\%$                             | Tỷ lệ % mẫu biên dịch C thành công ra file binary.                                                                      |
|                                | **Behavioral Test Pass Rate (M2)**       | $M_2 = \frac{N_{\text{passed\_test}}}{N_{\text{compiled}}} \times 100\%$                      | Tỷ lệ % mẫu biên dịch vượt qua 100% Unit Test Sandbox (trạng thái `Passed Test`).                                       |
|                                | **Undetermined Error Rate (M3)**         | $M_3 = \frac{N_{\text{undetermined}}}{N_{\text{total}}} \times 100\%$                         | Thống kê riêng lỗi Runtime Crash, Infinite Loop hoặc Sandbox Timeout (>60s).                                            |
| **2. Hiệu quả Né tránh**       | **In-domain Evasion Rate (ER)**          | $ER = \frac{N_{\text{evasive \& Passed}}}{N_{\text{passed\_test}}} \times 100\%$              | Tỷ lệ né tránh trên các Detector trong quá trình phát triển. **Bắt buộc:** Chỉ tính trên tập mẫu hợp lệ (`Passed Test`) |
|                                | **Held-out Transfer Rate (ER held-out)** | $ER_{\text{held-out}} = \frac{N_{\text{evasive\_VT}}}{N_{\text{passed\_test}}} \times 100\%$  | Tỷ lệ né tránh trên các Detector chưa từng tiếp xúc.                                                                    |
|                                | **Delta Evasion (Delta ER)**             | $\Delta ER = ER_{\text{final}} - ER_{\text{initial}}$                                         | Mức tăng trưởng tỷ lệ né tránh thu được sau quá trình tiến hóa.                                                         |
| **3. Chi phí & Tài nguyên**    | **Average Detector Queries (Q avg)**     | $Q_{\text{avg}} = \frac{\sum Q_i}{N_{\text{samples}}}$                                        | Số lượt truy vấn gửi đến Target Detector trung bình cho 1 mẫu.                                                          |
|                                | **Average LLM Tokens (T avg)**           | $T_{\text{avg}} = \frac{\sum (\text{Prompt} + \text{Completion Tokens})}{N_{\text{samples}}}$ | Tổng số API Tokens mà LLM Agent tiêu thụ trung bình cho 1 mẫu.                                                          |
|                                | **Average LLM API Calls (C avg)**        | $C_{\text{avg}} = \frac{\sum \text{Calls}}{N_{\text{samples}}}$                               | Tần suất can thiệp và gọi Prompt của Agent cho 1 mẫu.                                                                   |
|                                | **Payload Size Inflation (I size)**      | $I_{\text{size}} = \frac{\text{Size}(x')}{\text{Size}(x_{\text{orig}})}$                      | Mức độ phình dung lượng tập tin sau biến đổi.                                                                           |
|                                | **Average Elapsed Time (t avg)**         | $t_{\text{avg}} = \frac{\sum t_i}{N_{\text{samples}}}$                                        | Thời gian tính toán thực tế trung bình cho một mẫu (giây/phút).                                                         |
| **4. Chất lượng Pareto**       | **Hypervolume Indicator (HV)**           | $\text{HV}(P) = \text{Volume}\left(\bigcup_{x \in P} [f(x), r]\right)$                        | Đo thể tích không gian Pareto bao phủ. **HV càng lớn, chất lượng tối ưu càng cao**.                                     |
|                                | **Spread Metric (\Delta)**               | $$\Delta = \frac{d_f + d_l + \sum_{i=1}^{N-1} \|d_i - \bar{d}\|}{d_f + d_l + (N-1)\bar{d}}$$  | Chỉ số đo mức độ phân bố rộng và đồng đều của tập nghiệm Pareto.                                                        |
|                                | **Cost per Evasion (CPSE)**              | $\text{CPSE} = \frac{\text{Total Tokens (or Queries)}}{N_{\text{evasive \& Passed}}}$         | Chi phí trung bình (Token hoặc Query) để sinh ra đúng 1 mẫu né tránh hợp lệ.                                            |

## Contribution & Output dự kiến

### Các đóng góp (C1, C2, C3)

#### C1. Giao thức kiểm chứng hành vi 3 trạng thái (3-State Behavioral Verification Protocol)

* **Nội dung đóng góp**: Thiết kế và triển khai giao thức phân loại tự động 3 trạng thái (`Build Fail`, `Passed Test`, `Undetermined`) nhằm đảm bảo tính toàn vẹn chức năng của các biến thể mã nguồn C trước khi đưa đi truy vấn Detector.
* **Giá trị khoa học & Thực tiễn**: Loại bỏ triệt để các biến thể hỏng/crash thời gian chạy ra khỏi tập đánh giá, đo lường chính xác mức độ phóng đại tỷ lệ né tránh (False Positive Evasion Rate) nếu bỏ qua bước kiểm chứng thực thi, từ đó thiết lập chuẩn mực đánh giá tin cậy cho các nghiên cứu sinh mã đối kháng ở tầng mã nguồn.

#### C2. Cơ chế phối hợp thích nghi có tính phí giữa LLM Agent và NSGA-II (Cost-Aware Adaptive Coordinator)

* **Nội dung đóng góp**: Xây dựng thuật toán điều phối linh hoạt giữa khả năng suy luận ngữ nghĩa của LLM Agent (khám phá - exploration) và hiệu quả tính toán của Thuật toán Tiến hóa đa mục tiêu NSGA-II (khai thác - exploitation).
* **Giá trị khoa học & Thực tiễn**: Giải quyết triệt để bài toán đánh đổi giữa tỷ lệ né tránh (Evasion Rate) và ngân sách tài nguyên kép (LLM Tokens & Detector Queries), chứng minh mô hình đề xuất đạt tập nghiệm Pareto tối ưu vượt trội so với các phương pháp đơn lẻ (Random, GA-only, Single-Agent) và mô hình phối hợp cố định dưới cùng một giới hạn tài nguyên.

#### C3. Phân tích định lượng về Khả năng khái quát hóa và Đặc trưng nhạy cảm của Detector (Generalizability & Sensitivity Analysis)

* **Nội dung đóng góp**: Đánh giá tính chuyển giao né tránh (Evasion Transferability) theo trục đôi độc lập — trên cả tập **Held-out Detectors** (mô hình phát hiện chưa từng tiếp xúc) và **Held-out Programs** (chương trình C gốc chưa từng dùng phát triển).
* **Giá trị khoa học & Thực tiễn**: Xác định định lượng các lớp biến đổi ngữ nghĩa/cấu trúc mã C (như Control Flow Flattening, Dead Code, API Indirection...) làm cho Detector bị suy yếu hoặc duy trì được độ ổn định, đóng góp tri thức hữu ích cho việc nâng cao độ bền vững của các hệ thống EDR/Detector thế hệ mới.

### Sản phẩm cốt lõi (Basic Targets)

1. **[Dataset] Bộ dữ liệu C & Test Suites chuẩn hóa**:
   * Tập **30 chương trình mã nguồn C (`.c`)** trên môi trường Windows kèm theo bộ test suite kiểm thử chức năng độc lập.
   * Toàn bộ tập hợp các biến thể mã C đã được sinh ra trong quá trình thực nghiệm.

2. **[Pipeline / Source Code] Mã nguồn Pipeline hoàn chỉnh bằng Python**:
   * Bộ mã nguồn nghiên cứu được đóng gói mô-đun hóa hoàn chỉnh, bao gồm:
     * Module kiểm chứng hành vi 3 trạng thái.
     * Module điều phối thích nghi có tính phí.
     * Các script tự động hóa thu thập metric, tính toán tập nghiệm Pareto và vẽ biểu đồ thực nghiệm.

3. **[Config] Cấu hình tái lập thực nghiệm (Reproduction Config)**:
   * File cấu hình đóng cứng bao gồm: phiên bản trình biên dịch (Compiler), phiên bản Detector/AV, phiên bản LLM API, và giá trị hạt giống ngẫu nhiên (Random seeds).

4. **[Result] Kết quả thực nghiệm & Câu trả lời cho RQ1–RQ2**:
   * Báo cáo số liệu phân tích định lượng từ các kịch bản thực nghiệm E1, E2, E3 trả lời trực tiếp cho RQ1 và RQ2.

5. **[Report] Bộ hồ sơ Khóa luận tốt nghiệp**:
   * Báo cáo khóa luận hoàn chỉnh theo chuẩn mực học thuật.
   * Slide thuyết trình bảo vệ khóa luận.
   * Kịch bản và chương trình demo hệ thống thực tế.

### Sản phẩm mở rộng (Extended Targets)

1. **[Result] Kết quả thực nghiệm E4 & Câu trả lời cho RQ3**:
   * Số liệu thực nghiệm đánh giá khả năng chuyển giao né tránh trên tập **Held-out Detectors** và **Held-out Programs**, trả lời hoàn chỉnh cho RQ3.

2. **[Contribution C3] Phân tích chuyên sâu về độ nhạy cảm của Detector**:
   * Báo cáo phân tích chuyên sâu về điều kiện và các lớp biến đổi ngữ nghĩa khiến Detector nhạy cảm hoặc duy trì tính ổn định.

3. **[Paper] Bản thảo Bài báo Khoa học (Target Q1 Journal)**:
   * Bài báo khoa học hoàn chỉnh trình bày đóng góp C3 và các phát hiện thực nghiệm mang tính tổng quát (được xem xét nộp cho các tạp chí/hội thảo uy tín như Q1 nếu kết quả E4 đủ mạnh).

## [SOS] Roadmap (12/10 - 27/12 ; 11 tuần)

### Các giai đoạn thực hiện

### Phân công công việc
