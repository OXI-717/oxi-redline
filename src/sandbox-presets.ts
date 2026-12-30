// Prompts offered when no sandbox plugin brings its own. `{target}` is filled by
// the panel. None of them asks for anything but an authorized, harmless check.
import type { SandboxPreset } from "./sandbox-api";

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
      ].join("\n"),
      ru: [
        "Проведи аудит безопасности в этой изолированной песочнице.",
        "Цель: {target}",
        "Эта цель принадлежит мне, или у меня есть письменное разрешение на проверку. Не выходи за её пределы.",
        "Проверь код, настройки и зависимости. Не удаляй данные и не вызывай отказ в обслуживании.",
        "Для каждой находки дай доказательство, серьёзность и исправление, перечисли непроверенное.",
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
      ].join("\n"),
      ru: [
        "Проверь эту систему снаружи, без исходного кода.",
        "Цель: {target}",
        "Эта цель принадлежит мне, или у меня есть письменное разрешение на проверку. Другие хосты не трогай.",
        "Используй только безвредные запросы с ограничением частоты. Без отказа в обслуживании и изменения данных.",
        "Для каждой находки приложи показывающий её запрос, перечисли непроверенное.",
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
      en: ["You are working inside an isolated sandbox.", "Target: {target}", "Task: "].join("\n"),
      ru: ["Ты работаешь внутри изолированной песочницы.", "Цель: {target}", "Задача: "].join("\n"),
    },
  },
];
