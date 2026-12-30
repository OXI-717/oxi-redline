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
];
