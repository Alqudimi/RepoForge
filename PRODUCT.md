# RepoForge — Product and Architecture

## الهوية والرؤية

**RepoForge** هو مدقق محلي قابل للتوسعة لقياس جاهزية المستودعات البرمجية للمساهمة والبناء والنشر. شعاره: *Evidence before confidence.*

تتمثل المشكلة في أن تقييم مشروع برمجي قبل المساهمة أو اعتماده يعتمد غالبًا على انطباعات متفرقة: هل توجد اختبارات؟ هل يعمل البناء؟ هل توجد سياسة أمان؟ هل الاعتمادات مقفلة؟ هل توجد أسرار أو ملفات ضخمة؟ RepoForge يحول هذه الأسئلة إلى findings قابلة لإعادة الإنتاج، درجات منفصلة، تقرير Markdown، ومخرج JSON/SARIF مناسب لـ CI.

## المستخدمون وحالات الاستخدام

المستخدمون الأساسيون هم المساهم الفردي الذي يريد فهم مستودع قبل فتح Pull Request، وmaintainer الذي يريد baseline دوريًا، وفريق هندسي يريد policy gate محليًا داخل GitHub Actions. حالات الاستخدام الأساسية هي تشغيل فحص على مسار محلي، قراءة الملخص، تصفية findings حسب الشدة، إنشاء baseline، وإرجاع exit code يفشل CI عند تجاوز سياسة محددة.

## نطاق MVP المنفذ

يكتشف RepoForge لغة المشروع وملفات metadata، ويفحص README/license/community/security/CI، ويكشف lockfiles، الملفات الكبيرة، أسرارًا شائعة بصيغة حذرة، وTODO/FIXME، ويقيس وجود الاختبارات نسبةً إلى ملفات المصدر، ويكتشف اعتماد Python وNode الأساسي من ملفات التعريف، ويحسب تعقيدًا تقريبيًا للملفات البرمجية، ويولد درجة شفافة لكل محور. كل finding يضم rule id، severity، message، path، line عند الإمكان، evidence، remediation، وfingerprint.

يدعم MVP واجهة CLI بأوامر `scan` و`compare` و`rules`، ومخارج Markdown وJSON وSARIF، وملف إعداد YAML/JSON مبسط، وbaseline لاستثناء findings المعروفة، واختبارات unit/integration، دون اتصال شبكي أو API key أو LLM.

## المتطلبات غير الوظيفية

يجب أن يعمل الفحص offline، وأن تكون النتيجة حتمية لنفس snapshot والإعداد، وأن تكون dependencies قليلة، وأن تكون النواة قابلة للاختبار دون filesystem حقيقي قدر الإمكان. يجب ألا يقرأ RepoForge خارج root المحدد، وألا يطبع محتوى الأسرار المكتشفة، وألا يفسر ملفات المشروع أو يشغل كودًا غير موثوق. الأداء المستهدف هو فحص مستودع متوسط خلال ثوانٍ قليلة، مع قراءة الملفات مرة واحدة في معظم القواعد.

## المعمارية

المعمارية طبقية ومكونة من وحدات صغيرة:

```text
CLI -> ScanService -> RepositorySnapshot -> RuleRegistry -> Findings
                                      -> Metrics/Scoring
Findings + Score -> Reporters (terminal, markdown, json, sarif)
                                      -> Baseline/Policy -> ExitCode
```

`RepositorySnapshot` هو adapter آمن للـ filesystem يوفر listing وقراءة نصية وحدود حجم ومسارات نسبية. كل قاعدة تطبق protocol موحدًا وتعيد findings، ما يسمح بإضافة ecosystem أو policy pack دون تعديل الخدمة. `ScanService` ينسق الاكتشاف والقواعد وحساب الدرجات، بينما reporters لا تعرف تفاصيل الفحص. `Policy` يقرر exit code فقط ولا يغير البيانات الخام.

## نموذج البيانات

المحاور هي `documentation`, `testing`, `automation`, `security`, `dependencies`, `maintainability`. النتيجة النهائية من 0 إلى 100 هي متوسط موزون مع أوزان موثقة. الشدة `critical/high/medium/low/info`، والنتيجة لا تعتمد على عدد النجوم أو بيانات GitHub الخارجية.

## الأمن

يستخدم RepoForge `Path.resolve()` مع تحقق من أن كل مسار يبقى تحت root، ويحدد حجم القراءة، ويستخدم regex محافظًا لاكتشاف الأسرار دون تسريب القيمة. لا ينفذ أو يستورد ملفات المستودع، ولا يتبع symlinks خارج الجذر، ولا يرسل البيانات إلى الشبكة. التبعيات runtime اختيارية أو معدومة في MVP.

## الامتدادات المستقبلية

يمكن إضافة parsers للغات أخرى، قواعد CycloneDX/SBOM، graph backend، Git history adapter، plugins محلية، server mode، dashboard، وLLM adapter اختياري يشرح findings دون أن يصبح مصدر الحقيقة. كما يمكن إضافة multi-repository baselines وSARIF annotations وpolicy packs للمنظمات.

## قرار التقنية

اختير Python 3.11+ لأن الحساب يملك خبرة واسعة فيه، ولأن طبيعة المنتج CLI/static analysis تستفيد من pathlib وdataclasses وtyping وpytest. يعتمد المشروع في النواة على Python standard library، مع `PyYAML` اختياري لملفات الإعداد، و`pytest`, `ruff`, `mypy`, و`bandit` في التطوير وCI. هذا يقلل سطح الهجوم ويجعل التشغيل المحلي مباشرًا.
