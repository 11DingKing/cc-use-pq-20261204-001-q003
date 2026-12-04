# 乡镇金融服务点 IPv6 首跳防护核验

分散服务点用这个命令行工具核对已经收录的 IPv6 路由器通告、邻居和采集端运行摘要。它根据交换口、登记设备与网段政策检查观察归属，计算默认路由、在链前缀及登记邻居的当前依据。需要处置的明确异常、待补资料和无采集覆盖分别显示。

工具不会发起网络访问，也不会配置路由器或生成报文。输入由受信采集人或上游受控系统写入，采集人和操作员标签由本地文件及账号访问权限保障。示例只用文档专用 IPv6 地址、合成证据与独立临时库。状态是对证据的判断，不能证明终端实际完成业务连接。

## 使用

运行环境为 Node.js 22.23.4，无第三方应用依赖。使用 `node --disable-warning=ExperimentalWarning bin/townlink.mjs --help` 查询命令。每次办理从标准输入接受一个 UTF-8 JSON 对象。命令前可用 `--db` 指定 SQLite 路径，`--at` 提供受控办理时间，默认使用系统时间。所有时间使用带毫秒的 UTC。

入口 `npm test` 运行业务测试，`npm run build` 检查源文件语法，`npm run acceptance` 用独立 CLI 进程从建库跑到登记证据、异常处置、恢复、历史复查和日志重放。`npm run permits` 用合成父范围演示委派收回、车上补交资料和改发新范围。示例 JSON 的结构由 `examples/lab.mjs` 展示。

## 登记与来件

- `initial` 接收 `id`、`activeFrom`、`sites`。场站含 `id` 和 `segments`。每个网段有 `id`、`requireDefault`、`heartbeatSeconds` 及 `prefixes`、`routers`、`neighbors`、`collectors`。前缀声明 `cidr`、`autonomous`、`required`，路由器登记 `id`、`port`、链路本地 `address`、`mac`、`default` 与允许通告的 `prefixes`。登记邻居含 `id`、`port`、`address`、`mac` 和 `required`；采集端含 `id`、`ports`、`kinds`、`maxAgeSeconds`。
- `delegation` 登记县里给网点的上游范围，接收 `id`、`operator`、`site`、`cidr`、`activeFrom` 及可选 `activeThrough`、`note`。同一网点同一时段的重叠委派会被拒收；结束用 `delegation-close` 提交 `id`、`operator`、`effectiveAt`。
- `allocation` 登记网点给服务车发放的子范围，接收 `id`、`operator`、`site`、`segment`、`vehicle`、`delegation`、`cidr`、`activeFrom` 及可选 `activeThrough`、`note`；结束用 `allocation-close`。子范围必须完整落在一份有效上游委派和本站已登记前缀之内，生效时只能有一份有效委派可作依据。同一网点同一时段两份在用子范围不得重叠，同一服务车也不得同时持有两份发放。相邻网点的独立发放互不影响。发放的安全使用期取自身期限与父委派期限（含后来登记的缩短）的较早者。
- `capture` 接收 `id`、站点/网段二元组 `scope` 及 `entries`。每项除了 `id`、`collector`、`port`、`kind`、`capturedAt`，还提供 `body`。通告 `advertisement` 的属性为 `source`、`mac`、`hopLimit`、`routerSeconds`、`preference`、`prefixes`。每个前缀注明 `prefix`、`validSeconds`、`preferredSeconds`、`autonomous` 和 `onLink`。邻居 `neighbor` 含 `address`、`mac`、`state`（present 或 gone）。心跳 `heartbeat` 含 `healthy` 和采集端记录的 `sequence`。
- 只在来件中逐条核对采集端的端口、站点与类别权限。批次中出现无法授权或重复编号的条目时，会整体拒收。格式与来源符合归档合同但违反现行首跳政策的观察，仍保留为异常证据。相同输入反复提交不会追加历史。同批中可收录在不同政策期采集的观察，各自按实际采集生效时刻归档。

## 核验与处置

- `status` 根据 `scope` 核验网段，`region` 汇总场站或全域。可提供 `reference` 和 `knownAt`，区分采集时刻与系统何时知道。默认只使用参考时间已经收到的证据。需有当前健康心跳、获准的默认路由、必需前缀和对应邻居才能报告 ready。明确异常为 blocked，采集条件无法确认时为 unobserved，仍缺必要运行证据时为 incomplete。路由器零有效期仅撤回该默认路由；有单独期限的前缀到期前仍可保留。前缀优选和可用期分开。对同一目标在同刻互相矛盾的采集，保留冲突并等待更新，不能按入库先后选一个。
- 网段前缀一旦拆给服务车发放，通告必须落在覆盖该时刻的有效发放代次之内；发放收回、父委派收回或改发之后补交的本地通告显示为 `unbacked` 待补资料，不能续活旧发放。`permits` 使用 `scope` 查每个获准前缀当前的 `permit` 状态（active、lapsed、unmanaged）、在用发放及有效上游依据，`delegation-status` 和 `allocation-status` 按编号追查一份委派或发放的安全使用期与依据候选。
- `timeline` 使用 `scope`、`start`、`end` 查询历史。它按当时已经收录的材料与各期限变化划分状态。`horizon` 查询已知观察能支持网段到什么时间，`district-horizon` 对各网段按最早缺口排序。两者以当前无更多来件为假设，使用 `end` 和可选 `start`。已批准的政策生效后需要新证据，预估不会自动为新政策担保。
- `inventory` 查场站登记清单，`ports` 查某个交换口的设备许可、采集端和运行状态。`observation` 按 `id` 查一条证据。`evidence` 按 `scope`、`from`、`to` 查询采集时间区间，可按 `kind`、`policy` 或 `collector` 筛选。分页沿用响应中的 `reference` 并把 `next` 传为 `after`。`reasoning` 给出当前或历史状态实际引用了哪些来件和所承担的用途。
- `proposal` 使用 `id`、`operator`、`expectedPolicy` 与完整 `candidate` 预览政策影响。另一位操作员使用 `review`，提交 `id`、`operator`、`decision`（approve 或 reject）及预览 `digest`。政策不能追溯生效。影响被新来件改变时，旧批准不成立。预览仅用于比较，正式新政策需要重新取证。
- `incident` 使用 `id`、`scope`、异常的 `code`、`key`、`owner` 和 `operator` 登记实际发现。`incident-resolve` 使用 `id`、`operator`、`decision`（recovered 或 closed）与 `note`。确认恢复要求网段现行就绪并有登记以后采集的业务证据。closed 只记录办结理由。`proposal-status` 和 `incident-status` 按编号查询。
- `audit` 支持 `kind`、`after`、`limit` 与独立保存的 `anchor`。锚点包含 `sequence` 和 `digest`。`verify` 使用原始办理重放比对事件和物化数据，可带锚点检验日志是否被截短或改写。
