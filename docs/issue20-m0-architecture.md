# M0: архитектура и карта переходов #20/#14

Дата анализа: 2026-12-25. База: `issue/20`, HEAD `b0e1d91`, плюс
незакоммиченный diff и новые файлы рабочего дерева. Этот документ описывает
**текущее дерево**, а не возможности развёрнутого приложения.

Источники требований: [#20](https://gitea.home.bukafka.tech/home/wgoctopus/issues/20),
[#14](https://gitea.home.bukafka.tech/home/wgoctopus/issues/14),
[уточнение #14](https://gitea.home.bukafka.tech/home/wgoctopus/issues/14#issuecomment-2278),
`docs/issue20-evidence-snapshot.md`, `docs/issue20-lab.md` и
`/home/ill/.opencode/plan/issue20-dod-execution.md`.

## Задача и инварианты

После сбоя SSH или процесса старое удалённое действие может продолжаться и
менять узел. Следующий runner не вправе считать отсутствие ответа, истечение
lease или наличие локальной блокировки доказательством завершения действия.
Если доказательства нет, он не выполняет новую мутацию, не удаляет временный
ключ и сообщает конкретную причину. Одновременные writer-ы не должны
записывать несовместимые состояния. Успех требует проверенного постоянного
SSH-доступа и `sudo` в новой сессии, а не только успешного выполнения команды.

Ограничения архитектуры: SQLite и PostgreSQL, несколько процессов
оркестратора, падение процесса в любом месте, недоступная нода и неучтённые
старые команды. Протокол должен работать с #14 retry, checkpoint и handoff,
сохраняя историю и принадлежность ключей. Изменения production и других
нод/VPN не входят в M0; production rollout требует отдельного разрешения.

## Фактический поток и границы

```text
API / Web UI / auto_provision
  -> create_job -> job + steps в DB
  -> run_job -> claim -> step -> intent -> SSH -> step/result -> job
                        |                  |
                        +-> checkpoint     +-> handoff / cleanup / network
  -> recover_interrupted / retry / legacy read-only reconciliation
```

Факты, влияющие на решение:

* `node_fence.py` хранит owner/generation/lease, проверяет их под SQLite
  `BEGIN IMMEDIATE` либо PostgreSQL row lock. Это защита записи в DB, а не
  подтверждение остановки remote процесса.
* `create_job` может сохранить fence; `cancel_fenced_queued` проверяет её в
  транзакции. `run_job` отказывает fenced job до запуска, а
  `recover_interrupted` пропускает fenced `running`. Нынешние API/UI и auto
  не передают fence. Следовательно, прототип не является включённым протоколом.
* `provision_remote_guard.py` и `provision_durable_result.py` — отдельные
  примитивы; наличие guard не останавливает прежнюю команду, не соблюдающую
  guard. Durable private-file результат не является универсальным результатом
  для произвольных шагов. `provision_legacy_plan.py` не подключён к runner и
  отказывает при необходимости установки пакетов.
* Устаревший процесс может обойти lock или пережить родителя. Отсутствие
  авторитетного доказательства quiescence — постоянный ручной fail-closed
  для такой истории, а не условие для повторной мутации.

## Карта писателей и вызовов

Ниже — логические границы транзакций; номера строк относятся к текущему дереву
и при изменении кода должны уточняться по именам функций. «Нужен fence»
означает проверку в том же commit, а не предварительную проверку в другом
соединении. Уже существующие нефенсированные production-пути нельзя считать
защищёнными.

| Владелец и точка | Что читает/записывает, внешнее действие | Текущее состояние → требование |
|---|---|---|
| `api.py:start_provision`, `webui.py` вызовы `create_job`/`run_in_background`, `provision.py:auto_provision` | создают/запускают работу; API startup вызывает `recover_interrupted` | fence не передаётся → M1 сохраняет существующую совместимость и запрет fenced SSH; M2 передаёт identity по всему новому пути и не смешивает writers |
| `provision.py:prepare_candidate` | создаёт/читает `ProvisionCandidate`, связанный с учётными данными | контекст кандидата должен быть связан с тем же fence до записи и до последующего SSH |
| `provision.py:create_job`, `validate_retry` | node, parent/steps/handoff; создание job и steps, проверка retry | опциональная проверка fence уже есть; повторно проверить lineage и порядок fence → node → jobs/steps |
| `provision.py:run_job` claim/preflight | node lock, поиск активного job, блокировка job; preflight может записать `failed`, claim записывает `running`, восстанавливает checkpoint | fenced job сейчас отклонён; M1 покрывает **все** ветви записи одним fence в транзакции, без открытия SSH |
| `provision.py:run_job` step loop | `ProvisionStep` pending/running/ok/skipped/failed, log/outputs, после него job succeeded/failed/cancelled и events | каждая запись шага и финального job — новая транзакция; перед каждой проверка job/node и актуальной identity под fence; stale writer ничего не фиксирует |
| `provision.py:commit_handoff` | создаёт handoff, обновляет credentials `Node`, удаляет candidate; затем другие шаги продолжают работу | сейчас блокирует node; M1 добавить fence до node, сверку job/candidate и атомарную запись |
| `provision.py:update_network_checkpoint`, `start_network_mutation`, `complete_network_step`; `provision_addresses.py:addresses`, `_save`, `hop_network` | intent сети, состояние адресов, checkpoint и завершение шага; `ip`/network manager/конфиги на ноде | fence на каждой DB-границе; intent до SSH, итог и step в одной транзакции; незавершённый intent блокирует повтор |
| `provision_checkpoint.py:restore_checkpoints`, `associate_historical_handoff` | копирует успешные outputs в retry и связывает исторический handoff с job | владелец транзакции передаёт проверенный fence; блокировать parent и target в стабильном порядке, не переносить спорный результат |
| `provision_cleanup_intent.py:record_cleanup_intent`, `verify_and_record_cleanup_intent` | проверяет свежий permanent SSH, пишет `ProvisionCleanupIntent` и привязывает pre/post-image к identity | проверять fence внутри транзакции записи intent; proof должен соответствовать той же identity и snapshot |
| `provision_cleanup_transport.py:locked`, `prepare`, `record_intent`, `recheck`, `apply`, `completed`; `provision_cleanup_transaction.py` | блокирует node, проверяет running job, меняет authorized_keys, затем записывает состояние handoff | fence до node/job/handoff при DB writes; внешнюю мутацию защищать удалённым guard и durable result, а не держать DB lock как доказательство |
| `provision_legacy_key_intent.py:key_creation_intent`, `create_intended_key`; `provision_legacy_mutation.py:reserve_legacy_mutation`, `complete_legacy_mutation` | журнал intent/result в outputs, отдельный SSH key script | прототипы проверяют fence, но не подключены к runner; SSH success сам по себе не durable result; сохранять ambiguity до доказательства результата |
| `provision_legacy_recovery.py:recovery_evidence`, `reconcile`; `provision_legacy_plan.py:plan_recovery`, `apply_recovery` | проверяют исторические jobs/steps/handoff и фактическую ноду; план сейчас только read-only | итоговое решение и изменение журналов должны быть атомарны с fence; новые мутации только по M2, иначе конкретный отказ |
| `provision.py:cancel_fenced_queued`, `recover_interrupted` | отмена не начатого fenced job; стартовая обработка running jobs | отмена уже fence-проверена; recovery не должен переводить неизвестный running в безопасно завершённый или разрешать повтор |
| `service.py:lock_network_edit`, `provision_cleanup_transport.py:locked`, API/UI редактирование node | конкурентное изменение конфигурации и credentials вне обычного шага | сопоставить писателей с картой блокировок и запретить изменение контекста при активной операции; при миграции исключить старые версии |
| `provision_steps.py` (`packages`, `docker`, `mgmt_user`, `fail2ban`, `harden`, `token`, `pull_key`, `image`, `run_agent`) и `provision_addresses.py` | реальные remote команды, файловые/сервисные/сетевые эффекты | каждый поддержанный mutation должен перейти на M2 protocol; не полагаться на общую обёртку, не охватывающую дочерние процессы |
| `provision_durable_result.py`, `provision_remote_guard.py`, `provision_journal.py` | remote guard, durable file и журнал; не все пути вызываются runner | использовать только после связывания intent/identity/результата; неизвестные схемы и неподдержанные операции оставлять fail-closed |

`metrics.py`, `provision.py:job_view/list_jobs`, а также проверки
`agent_images.py`, `webui.py` и `provision_cleanup_core.py`, которые только
читают журнал, не являются писателями; при изменении условий допуска их
чтение всё равно должно соответствовать транзакционным правилам. Файловые
операции `provision_key_install.py` и `provision_cleanup_remote.py` относятся
к удалённому mutation boundary, даже если локальная DB там не меняется.

## ADR M0: fencing в DB + удалённый guard и durable result

**A — выбранный подход.** Использовать текущую DB fence как обязательную
identity для всех новых writer-транзакций и отдельный удалённый протокол:
quiescence → guard → revalidation → durable intent/result → commit. На
SQLite захватывать `BEGIN IMMEDIATE`, на PostgreSQL блокировать fence row;
дальнейший порядок: fence → node → job(s), в стабильном порядке ID → steps,
handoff и intents. Не удерживать DB-транзакцию на весь SSH. В каждой новой
транзакции повторно проверять owner/generation/lease и принадлежность job.

**B — внешний сериализатор или worker-lock.** Один worker/распределённая
очередь может снизить число пересечений, но не защищает забытый DB writer,
старый процесс после lease expiry или команду, пережившую SSH. Он всё равно
требует fencing всех писателей и удалённого guard/result; добавляет отдельный
сервис, эксплуатацию и failure modes. Для текущей архитектуры отвергнут как
источник корректности; позднее может быть оптимизацией, не заменой A.

**C — только удалённый flock.** Не защищает DB commit и не доказывает
остановку старого процесса, который не удерживает lock. Отвергнут.

Следствия A: нужно обновить все writer-ы и устранить инверсию порядка locks;
старые и новые writers нельзя запускать совместно. Fence не отменяет уже
запущенную команду, а guard с потерянным дескриптором не обеспечивает
quiescence. Для старого uncooperative процесса без доказательства окончания
поддерживаемого автоматического положительного пути **нет**. Надёжность и
целостность приоритетнее автоматического восстановления такого случая.
Решение принято для планирования M1; фактическое снятие запретов возможно
лишь после доказательств M2, а не после этого ADR.

## Исполнимые последующие майлстоуны

### M1: интеграция транзакций без remote mutation

1. В `node_fence.py` определить существующий контракт транзакционного
   `verify_node_fence` как единственную проверку; сохранить обязательный
   SQLite `BEGIN IMMEDIATE` и PostgreSQL row lock. Не создавать проверку по
   одному только локальному времени или до начала транзакции.
2. В `provision.py` передавать неизменяемые node/owner/generation в локальный
   контекст job, а для каждой ветви claim, preflight, step start/result,
   завершения и restart брать fence первым, затем проверять job identity и
   состояние. Возврат stale/expired — ошибка без записи. Существующий запрет
   SSH для fenced jobs сохранить до M2. Отделить условный переход от запуска:
   в M1 проверять его на тестовой DB, не подключая к production-вызовам;
   нельзя оставлять production job в `running` без исполняющего runner.
3. Протянуть тот же контракт в `provision_checkpoint.py`,
   `provision_cleanup_intent.py`, `provision_cleanup_transport.py`,
   `provision_addresses.py` и `provision_legacy_*` по строкам таблицы.
   Прямые старые вызовы не должны обходить fence в fenced контексте. В
   отдельных транзакциях, где job и node обновляются вместе, применять
   единый порядок locks; гонка с заменой поколения не может пройти по старой
   identity.
4. В конце M1 проверить SQLite и disposable PostgreSQL: независимые
   процессы, claim/step/result/cleanup/restart против замены поколения и
   lease expiry; две одновременные попытки claim; rollback при mismatch.
   Проверить отсутствие SSH-команд и неизменность старых журналов при отказе.
   Acceptance: все писатели из таблицы классифицированы и покрыты; не
   заявлять положительный recovery.

### M2: quiescence и реальные мутации

1. В `provision_legacy_recovery.py` определить набор доказательств для
   конкретных старых intent и не выдавать success при неизвестной истории.
   Неподдержанную историю блокировать, оставляя temporary access.
2. В `provision_remote_guard.py`/`provision_durable_result.py` и конкретных
   шагах связать operation ID, node/credential identity, исходное состояние,
   generation и результат. В одной удалённой защищённой области выполнять
   revalidation и мутацию, затем надёжно фиксировать результат. Проверить
   принадлежащие операции дочерние процессы и потери guard; не делать
   предположений о старых процессах без guard.
3. В `provision_steps.py`, `provision_legacy_plan.py`,
   `provision_legacy_key_intent.py` и соответствующих вызывающих местах
   подключать операции по одной поддерживаемой категории (packages, token,
   container/image, fail2ban, pull key). Для неподдержанных категорий вернуть
   конкретный отказ до SSH mutation. Каждый replay сравнивает identity и
   состояние, а несогласованность оставляет след для оператора.
4. После интеграции выполнить назначенные тесты, в том числе реальную старую
   команду, продолжающуюся после disconnect; потерю guard, частичный ключ,
   потерянный ответ, crash/restart и параллельный retry. Acceptance:
   положительный и отказной путь VM103, без двойной мутации и без удаления
   временного доступа при неопределённости.

### M3–M4

M3: на VM103 выполнить три точных сценария retry #14, проверить permanent
SSH+sudo в новой сессии, временный ключ и оба сообщения Probe; прогнать
профильные и полный suite. M4: подготовить миграцию и drain всех старых
writers, получить отдельное разрешение на production rollout, совместно
применить #14/#20 и закрыть issues только после доказательства каждого DoD.
Тестовая VM предназначена для необходимых, в том числе разрушающих тестов;
другие ноды/VPN и production не являются её частью.

## Исторические 22 ошибки: наблюдение M0

Авторизованное чтение #14 comment 2278 сообщает прежний результат
`24 passed, 22 failed`: read-only recovery не исполнял ожидаемые
недостающие действия, 12 тестов pull-key не достигали intent-пути.
Комментарий #20/2316 дополнительно указывает, что исторические падения были
частично заменены fail-closed тестами; их прежний точный поимённый список в
доступной записи не приведён.

На **свежей выборочной копии текущего дерева** в pod `issue20-suite`:

```text
cd /tmp/issue20-m0-analysis
PYTHONPATH=/tmp/issue20-m0-analysis/src:/tmp/lab-deps python -m pytest -q \
  --basetemp=/root/issue20-m0-pytest \
  tests/test_issue14_legacy_upgrade.py tests/test_legacy_key_intent.py
....................................................                     [100%]
52 passed in 15.96s
```

Таким образом, **из текущих тестов этих двух файлов не воспроизводится ни
одного падения**, но это не доказывает исправление исходных 22 сценариев:
`git diff` показывает, например, замену ожидаемого `succeeded` на `failed`
с операторской сверкой. До M3 восстановить доказательство положительных
сценариев либо для каждого явно задокументировать ограничение поддержки;
зелёный набор fail-closed тестов нельзя выдать за положительный recovery.

M0 не меняет исполняемый код. Для следующего этапа необходимо использовать
актуальный diff и повторно сверить эту карту при обнаружении нового writer.
