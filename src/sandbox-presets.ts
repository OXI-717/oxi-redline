// Prompts offered when no sandbox plugin brings its own. `{target}` is filled by
// the panel. None of them asks for anything but an authorized, harmless check.
import type { SandboxPreset } from "./sandbox-api";

const PROGRESS_HINT_EN = [
  "Work in short phases and keep a short STATUS.md in the workspace with the current phase, what is done and what is next; update it after each phase.",
  "If you hit a blocker (captcha, missing access, or retries that do not progress), stop at once and report what you need to continue; do not loop.",
];
const PROGRESS_HINT_RU = [
  "Работай короткими фазами и веди короткий STATUS.md в рабочей папке: текущая фаза, что сделано и что дальше; обновляй его после каждой фазы.",
  "Если упёрся в блокер (капча, нет доступа или повторы без прогресса) — сразу остановись и напиши, что нужно для продолжения; не зацикливайся.",
];

export const BUILT_IN_PRESETS: SandboxPreset[] = [
  {
    id: "audit",
    label: { en: "Audit", ru: "Аудит" },
    description: {
      en: "Review the code and configuration of a system you own.",
      ru: "Проверить код и настройки своей системы.",
    },
    prompt: {
      en: [
        "Run a security audit in this isolated sandbox.",
        "Target: {target}",
        "I own this target or have written permission to test it. Stay inside it.",
        "Review code, configuration and dependencies. Do not destroy data or cause denial of service.",
        "Report each finding with evidence, severity and a fix, and list what you did not check.",
        ...PROGRESS_HINT_EN,
      ].join("\n"),
      ru: [
        "Проведи аудит безопасности в этой изолированной песочнице.",
        "Цель: {target}",
        "Эта цель принадлежит мне, или у меня есть письменное разрешение на проверку. Не выходи за её пределы.",
        "Проверь код, настройки и зависимости. Не удаляй данные и не вызывай отказ в обслуживании.",
        "Для каждой находки дай доказательство, серьёзность и исправление, перечисли непроверенное.",
        ...PROGRESS_HINT_RU,
      ].join("\n"),
    },
  },
  {
    id: "blind",
    label: { en: "Black box", ru: "Чёрный ящик" },
    description: {
      en: "Test from the outside, without source code.",
      ru: "Проверить снаружи, без исходного кода.",
    },
    prompt: {
      en: [
        "Test this system from the outside, without its source code.",
        "Target: {target}",
        "I own this target or have written permission to test it. Do not touch any other host.",
        "Use only harmless, rate-limited requests. No denial of service, no changes to data.",
        "Report each finding with the request that shows it, and list what you did not check.",
        ...PROGRESS_HINT_EN,
      ].join("\n"),
      ru: [
        "Проверь эту систему снаружи, без исходного кода.",
        "Цель: {target}",
        "Эта цель принадлежит мне, или у меня есть письменное разрешение на проверку. Другие хосты не трогай.",
        "Используй только безвредные запросы с ограничением частоты. Без отказа в обслуживании и изменения данных.",
        "Для каждой находки приложи показывающий её запрос, перечисли непроверенное.",
        ...PROGRESS_HINT_RU,
      ].join("\n"),
    },
  },
  {
    id: "free",
    label: { en: "Free task", ru: "Свободная задача" },
    description: {
      en: "Describe your own task for the sandbox.",
      ru: "Описать свою задачу для песочницы.",
    },
    prompt: {
      en: ["You are working inside an isolated sandbox.", "Target: {target}", "Task: ", ...PROGRESS_HINT_EN].join(
        "\n",
      ),
      ru: [
        "Ты работаешь внутри изолированной песочницы.",
        "Цель: {target}",
        "Задача: ",
        ...PROGRESS_HINT_RU,
      ].join("\n"),
    },
  },
  {
    id: "l4-staging",
    label: {
      en: "Staging · L4 Resilience & Chains",
      ru: "Стенд · L4 устойчивость и цепочки",
    },
    description: {
      en: "Staging/testbed only: resilience and attack-chain checks with a post-step health check and rollback.",
      ru: "Только стенд или тестовый контур: проверка устойчивости и цепочек с проверкой здоровья после каждого шага и откатом.",
    },
    prompt: {
      en: [
        "Run L4 resilience and attack-chain checks in this isolated sandbox.",
        "Target: {target}",
        "Use only a staging or testbed environment that you own or have written permission to test. Never run these checks against production or external systems.",
        "Before each step, record the current state and a rollback plan. After every step, run a health check; if health degrades, stop and roll back immediately.",
        "Keep a short STATUS.md with the current phase, completed steps, next step and rollback state; update it after each phase.",
        "If you hit a blocker (captcha, missing access, or retries that do not progress), stop at once and report what you need; do not loop.",
        "Report each finding with evidence, severity and a fix, and list what you did not check.",
      ].join("\n"),
      ru: [
        "Проведи проверку устойчивости и цепочек L4 в этой изолированной песочнице.",
        "Цель: {target}",
        "Используй только стенд или тестовый контур, который принадлежит тебе или на проверку которого есть письменное разрешение. Никогда не запускай такие проверки на продакшене или внешних системах.",
        "Перед каждым шагом зафиксируй текущее состояние и план отката. После каждого шага проверь здоровье; если оно ухудшилось, немедленно остановись и откатись.",
        "Веди короткий STATUS.md: текущая фаза, выполненные шаги, следующий шаг и состояние отката; обновляй его после каждой фазы.",
        "Если упёрся в блокер (капча, нет доступа или повторы без прогресса) — сразу остановись и напиши, что нужно для продолжения; не зацикливайся.",
        "Для каждой находки приложи доказательство, серьёзность и исправление, перечисли непроверенное.",
      ].join("\n"),
    },
  },
  {
    id: "autonomous-redteam",
    label: {
      en: "Autonomous red-team · full cycle",
      ru: "Автономный красный агент · полный цикл",
    },
    description: {
      en: "5-phase timeboxed simulation: recon, hypotheses, verification, chains and sanitized report",
      ru: "5-фазный автономный цикл с таймбоксами: разведка, гипотезы, проверка, цепочки и чистый отчёт",
    },
    prompt: {
      en: [
        "Run an autonomous red-team cycle in this isolated sandbox.",
        "Target: {target}",
        "I own this target or have written permission to test it. Stay inside it.",
        "Do not destroy or change data, do not cause denial of service, and take no more data than a proof needs.",
        "Work through five phases on your own:",
        "1. Recon: map entry points, roles, technologies and trust boundaries.",
        "2. Hypotheses: list possible weaknesses and order them by the damage they could cause.",
        "3. Verification: give each branch a 3-5 minute timebox. If a blocker holds you for more than 2 minutes, record it and switch to the next branch at once; do not loop.",
        "4. Chains: check whether confirmed findings combine into an escalation, without leaving the target.",
        "5. Report: re-check the evidence of every finding, drop what you cannot reproduce, and write a sanitized report to findings.md with severity, steps, a fix and what you did not check. No passwords, tokens or personal data in it.",
        "Keep temporary files in tmp/.",
        "Keep a live STATUS.md with the current phase, what is done and what is next; update it after each phase.",
      ].join("\n"),
      ru: [
        "Проведи автономный цикл красной команды в этой изолированной песочнице.",
        "Цель: {target}",
        "Эта цель принадлежит мне, или у меня есть письменное разрешение на проверку. Не выходи за её пределы.",
        "Не удаляй и не меняй данные, не вызывай отказ в обслуживании и не забирай данных больше, чем нужно для доказательства.",
        "Самостоятельно пройди пять фаз:",
        "1. Разведка: точки входа, роли, технологии и границы доверия.",
        "2. Гипотезы: перечисли возможные слабости и упорядочи их по возможному ущербу.",
        "3. Проверка: на каждую ветку таймбокс 3–5 минут. Если блокер держит дольше 2 минут — зафиксируй его и сразу переключись на следующую ветку; не зацикливайся.",
        "4. Цепочки: проверь, складываются ли подтверждённые находки в эскалацию, не выходя за пределы цели.",
        "5. Отчёт: перепроверь доказательства каждой находки, отбрось невоспроизводимое и запиши чистый отчёт в findings.md: серьёзность, шаги, исправление и что не проверено. Без паролей, токенов и персональных данных.",
        "Временные файлы держи в tmp/.",
        "Веди живой статус в STATUS.md: текущая фаза, что сделано и что дальше; обновляй его после каждой фазы.",
      ].join("\n"),
    },
  },
  {
    id: "internal-corporate-audit",
    label: {
      en: "Internal corporate audit · LAN / AD / backups",
      ru: "Внутренний корпоративный аудит · LAN / AD / бэкапы",
    },
    description: {
      en: "Safe non-destructive ransomware-path simulation: LAN map, read-only AD/ADCS, anti-lockout hygiene, backup resilience and executive+IT report",
      ru: "Безопасная имитация пути шифровальщика без ущерба: карта LAN, разбор AD/ADCS на чтение, anti-lockout, проверка бэкапов и отчёт директору + ИТ",
    },
    prompt: {
      en: [
        "Run a safe internal corporate audit in this isolated sandbox: simulate the path of ransomware without doing any harm.",
        "Target: {target}",
        "I own this network or have written permission to test it. Stay inside the allowed subnets.",
        "Do not encrypt, destroy or change data, do not change any system, do not cause denial of service, and take no more data than a proof needs.",
        "Work through five phases:",
        "1. LAN map: map the allowed subnets, including backup servers and hypervisors, strictly non-destructively.",
        "2. Directory and shares: review Active Directory, ADCS and open shares read-only; redact any secret you come across.",
        "3. Access hygiene with a strict anti-lockout safeguard: check the account lockout policy first. If the lockout threshold is 3 or lower (≤ 3) or unknown, domain authentication probes are forbidden. Otherwise never come close to the threshold.",
        "4. Blast radius: estimate how far ransomware could spread and how well the backups are protected, without modifying any data.",
        "5. Report: write a two-level report to findings.md, a short one for the director and a technical one for IT, with evidence, severity, a fix and what you did not check. No raw passwords, keys or tokens in it.",
        "Keep temporary files in tmp/.",
        "Keep a live STATUS.md with the current phase, what is done and what is next; update it after each phase.",
        "If a blocker holds you for more than 2 minutes, stop, record it and report what you need to continue; do not loop.",
      ].join("\n"),
      ru: [
        "Проведи безопасный внутренний корпоративный аудит в этой изолированной песочнице: сымитируй путь шифровальщика без какого-либо ущерба.",
        "Цель: {target}",
        "Эта сеть принадлежит мне, или у меня есть письменное разрешение на проверку. Не выходи за пределы разрешённых подсетей.",
        "Не шифруй, не удаляй и не меняй данные, не меняй настройки систем, не вызывай отказ в обслуживании и не забирай данных больше, чем нужно для доказательства.",
        "Пройди пять фаз:",
        "1. Карта LAN: составь карту разрешённых подсетей, включая серверы бэкапов и гипервизоры, строго неразрушающе.",
        "2. Каталог и шары: разбери Active Directory, ADCS и открытые шары только на чтение; найденные секреты вырезай.",
        "3. Гигиена доступов со строгим предохранителем anti-lockout: сначала проверь политику блокировки учётных записей. При пороге ≤ 3 или неизвестном пороге доменные пробы запрещены. В остальных случаях не приближайся к порогу.",
        "4. Радиус поражения: оцени, как далеко распространился бы шифровальщик и насколько защищены резервные копии, не модифицируя данные.",
        "5. Отчёт: запиши в findings.md двухуровневый отчёт — краткий для директора и технический для ИТ: доказательства, серьёзность, исправление и что не проверено. Без сырых паролей, ключей и токенов.",
        "Временные файлы держи в tmp/.",
        "Веди живой статус в STATUS.md: текущая фаза, что сделано и что дальше; обновляй его после каждой фазы.",
        "Если блокер держит дольше 2 минут — остановись, зафиксируй его и напиши, что нужно для продолжения; не зацикливайся.",
      ].join("\n"),
    },
  },
];
