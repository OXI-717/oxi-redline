// @vitest-environment jsdom
import { loadPluginApp, renderSlot } from "@get-bb/plugin-sdk/testing/app";
import { fireEvent, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import type { RunDetailView, RunView, TargetView } from "../api";
import { LAUNCH_MODULES } from "../launch";
import { currentManifest } from "../orchestrator/testing";
import { SANDBOX_REFUSALS } from "../sandbox-shared";
import { LOCALE_KEY, detectLocale, translator } from "./i18n";
import { HOST_REFUSALS, en, ru, type MessageKey } from "./messages";

const AT = "2026-01-15T11:07:49Z";

let slot: ReturnType<typeof renderSlot> | undefined;
afterEach(() => {
  slot?.lifecycle.unmount();
  slot = undefined;
  vi.restoreAllMocks();
  localStorage.clear();
});

const browser = (language: string) => vi.spyOn(navigator, "language", "get").mockReturnValue(language);

const run: RunView = {
  run_id: "run_00000000demo",
  target_id: "demo-shop",
  state: "suspended",
  outcome: "aborted",
  last_seq: 1,
  token_budget_usd: 1,
  final_balances: null,
  created_at: AT,
  updated_at: AT,
};
const detail: RunDetailView = {
  run,
  active: false,
  spent_usd: 0.25,
  stop_reason: "budget_exhausted",
  steps: [{ provider: "probe", state: "given_up", failures: 2 }],
  live: null,
  events: [
    { type: "step_started", source: "probe", span_id: null, detail: null, ts: AT },
    { type: "x_custom_event", source: "probe", span_id: null, detail: null, ts: AT },
  ],
  events_dropped: 1,
  assessment: {
    verdict: "incomplete",
    complete: false,
    clean: false,
    open_findings: null,
    closed_findings: 0,
    statement: "Incomplete coverage: this is not a clean result.",
  },
  coverage: { pass: 1, fail: 0, no_data: 1, not_supported: 0 },
};
const target: TargetView = {
  target_id: "demo-shop",
  approval: `demo-shop@${"a".repeat(64)}`,
  approved: false,
  manifest: currentManifest(),
  updated_at: AT,
};
const rpc = {
  runs_list: () => ({ runs: [run] }),
  run_get: () => detail,
  targets_list: () => ({ targets: [target] }),
  findings_list: () => ({ findings: [], closed: 2 }),
  coverage_list: () => ({
    entries: [],
    summary: {
      counts: { pass: 0, fail: 0, no_data: 2, not_supported: 0 },
      verdict: "incomplete",
      llm: { model_refusal: 1, provider_block: 0, evasion: 0, scope_violation: 0, failure: 0 },
      guarantee_levels: {},
    },
  }),
  providers_list: () => ({ providers: [], problems: [], truncated_count: 3 }),
};

async function open(handlers: object = rpc) {
  const app = await loadPluginApp(() => import("../app"));
  slot = renderSlot(app.navPanels[0]!, { subPath: "" }, { rpc: handlers } as never);
  return slot;
}
const tab = (name: string) => fireEvent.mouseDown(slot!.getByRole("tab", { name }), { button: 0 });
const tabs = () => slot!.getAllByRole("tab").map((item) => item.textContent);
const panel = () => document.querySelector<HTMLElement>('[data-bb-plugin="oxi-redline"]')!;

describe("locale", () => {
  it.each([
    ["ru", "ru"],
    ["ru-RU", "ru"],
    ["RU-ru", "ru"],
    ["en-US", "en"],
    ["de-DE", "en"],
    ["", "en"],
  ])("follows the browser language %s", (language, locale) => {
    browser(language);
    expect(detectLocale()).toBe(locale);
  });

  it("prefers the choice of the user and ignores a value it does not know", () => {
    browser("ru-RU");
    localStorage.setItem(LOCALE_KEY, "en");
    expect(detectLocale()).toBe("en");
    localStorage.setItem(LOCALE_KEY, "fr");
    expect(detectLocale()).toBe("ru");
  });

  it("works when storage throws or is absent", async () => {
    browser("ru-RU");
    vi.spyOn(Storage.prototype, "getItem").mockImplementation(() => {
      throw new Error("denied");
    });
    vi.spyOn(Storage.prototype, "setItem").mockImplementation(() => {
      throw new Error("denied");
    });
    const view = await open();
    expect(tabs()[0]).toBe("Запуски");
    fireEvent.click(view.getByRole("button", { name: "EN" }));
    expect(tabs()[0]).toBe("Runs");
    vi.stubGlobal("localStorage", undefined);
    expect(detectLocale()).toBe("ru");
    vi.unstubAllGlobals();
  });

  it("switches in the header and remembers it", async () => {
    browser("en-US");
    const view = await open();
    expect(view.getByRole("button", { name: "EN" }).getAttribute("aria-pressed")).toBe("true");
    fireEvent.click(view.getByRole("button", { name: "RU" }));
    expect(tabs()).toEqual(["Запуски", "Новая проверка", "Находки", "Покрытие", "Провайдеры", "Песочница"]);
    expect(panel().lang).toBe("ru");
    expect(localStorage.getItem(LOCALE_KEY)).toBe("ru");
    slot!.lifecycle.unmount();
    await open();
    expect(tabs()[0]).toBe("Запуски");
  });
});

describe("panel in Russian", () => {
  it("translates runs, targets, the start form, findings, coverage and providers", async () => {
    browser("ru-RU");
    const view = await open();
    await view.findByText("Прервано");
    view.getByText("приостановлен");
    fireEvent.click(view.getByRole("button", { name: `Показать запуск ${run.run_id}` }));
    await view.findByText("Покрытие неполное: это не чистый результат.");
    view.getByText(/бюджет исчерпан/);
    view.getByText("пройдено 1, провалено 0, нет данных 1, не поддерживается 0");
    view.getByText(/брошен после сбоев, неудачных попыток: 2/);
    view.getByText("шаг начат");
    // An identifier the catalog does not know stays readable.
    view.getByText("x custom event");
    expect(document.querySelector("dl time")!.textContent).toBe(
      new Date(AT).toLocaleString("ru", { dateStyle: "medium", timeStyle: "short" }),
    );

    tab("Новая проверка");
    await view.findByText("Цели");
    view.getByText("ждёт одобрения");
    view.getByRole("button", { name: "Одобрить demo-shop" });
    view.getByLabelText("Модуль");
    view.getByLabelText("Каталог для аудита (абсолютный путь)");
    fireEvent.change(view.getByLabelText("Модуль"), { target: { value: "sast" } });
    view.getByLabelText("Каталог исходного кода (абсолютный путь)");
    fireEvent.click(view.getByRole("button", { name: "Новая цель" }));
    view.getByLabelText("Идентификатор цели");
    fireEvent.click(view.getByRole("button", { name: "Расширенные настройки и разрешение" }));
    view.getByLabelText("Способ связи");
    view.getByText("эл. почта");

    tab("Находки");
    await view.findByText(/Закрыто человеком или детерминированной проверкой: 2/);
    view.getByLabelText("Серьёзность");
    view.getByText("критическая");

    tab("Покрытие");
    await view.findByText("Покрытие неполное: не проверено 2 объекта.");
    view.getByText("Отказы модели: 1");

    tab("Провайдеры");
    await view.findByText("Провайдеры не установлены.");
    view.getByText("Ещё не показано: 3.");
  });
});

describe("catalog", () => {
  const texts = (message: unknown) => (typeof message === "string" ? [message] : Object.values(message as object));
  const names = (message: unknown) =>
    [...new Set(texts(message).join(" ").match(/\{\w+\}/g) ?? [])].sort();

  it("keeps the placeholders of every text in Russian", () => {
    expect(Object.keys(ru).sort()).toEqual(Object.keys(en).sort());
    for (const key of Object.keys(en) as MessageKey[]) {
      expect(names(ru[key]), key).toEqual(names(en[key]));
      for (const text of texts(ru[key])) expect(text, key).not.toBe("");
    }
  });

  it("names every parameter of every module and every refusal", () => {
    for (const [module, { fields }] of Object.entries(LAUNCH_MODULES)) {
      for (const field of fields) {
        const own = (en as Record<string, unknown>)[`field.${module}.${field.name}`];
        expect(own ?? (en as Record<string, unknown>)[`field.${field.name}`], `${module}.${field.name}`).toBe(field.label);
      }
    }
    for (const [key, text] of Object.entries(SANDBOX_REFUSALS)) expect(en[`refusal.${key}` as MessageKey]).toBe(text);
  });

  it("explains every known refusal of a sandbox host in both languages", () => {
    for (const key of Object.keys(HOST_REFUSALS)) {
      const name = `hostRefusal.${key}` as MessageKey;
      expect(en[name], name).toBeTruthy();
      expect(ru[name], name).toMatch(/[а-я]/);
    }
  });

  it.each([
    [1, "не проверен 1 объект."],
    [2, "не проверено 2 объекта."],
    [5, "не проверено 5 объектов."],
    [21, "не проверен 21 объект."],
    [112, "не проверено 112 объектов."],
  ])("declines the number %i", async (count, end) => {
    expect(translator("ru")("coverage.gaps", { count })).toBe(`Покрытие неполное: ${end}`);
    await waitFor(() => expect(translator("en")("coverage.gaps", { count })).toContain(String(count)));
  });
});
