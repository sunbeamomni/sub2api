import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import ServerLogManagementCard from "../ServerLogManagementCard.vue";

vi.mock("vue-i18n", () => ({
  useI18n: () => ({
    t: (key: string) => key,
  }),
}));

const mockShowSuccess = vi.fn();
const mockShowError = vi.fn();
vi.mock("@/stores", () => ({
  useAppStore: () => ({
    showSuccess: mockShowSuccess,
    showError: mockShowError,
  }),
}));

const mockGetSettings = vi.fn();
const mockUpdateSettings = vi.fn();
const mockGetFiles = vi.fn();
const mockCleanup = vi.fn();
vi.mock("@/api", () => ({
  adminAPI: {
    settings: {
      getServerLogSettings: (...args: unknown[]) => mockGetSettings(...args),
      updateServerLogSettings: (...args: unknown[]) =>
        mockUpdateSettings(...args),
      getServerLogFiles: (...args: unknown[]) => mockGetFiles(...args),
      cleanupServerLogFiles: (...args: unknown[]) => mockCleanup(...args),
    },
  },
}));

describe("ServerLogManagementCard", () => {
  beforeEach(() => {
    mockGetSettings.mockReset();
    mockUpdateSettings.mockReset();
    mockGetFiles.mockReset();
    mockCleanup.mockReset();
    mockShowSuccess.mockReset();
    mockShowError.mockReset();
  });

  it("loads server log files, validates limits, saves settings, and triggers manual cleanup", async () => {
    mockGetSettings.mockResolvedValue({
      retention_days: 0,
      max_total_size_gb: 0,
    });
    mockGetFiles.mockResolvedValue({
      log_dir: "/app/data/logs",
      enabled: true,
      file_count: 2,
      total_size: 2048,
      rotation_max_size_mb: 100,
      rotation_max_backups: 10,
      rotation_max_age_days: 7,
      files: [
        {
          name: "sub2api.log",
          size: 1024,
          mod_time: "2026-12-22T00:00:00Z",
          active: true,
        },
        {
          name: "sub2api-2026-12-01T00-00-00.000.log.gz",
          size: 1024,
          mod_time: "2026-12-01T00:00:00Z",
          active: false,
        },
      ],
    });
    mockUpdateSettings.mockResolvedValue({
      retention_days: 14,
      max_total_size_gb: 20,
    });
    mockCleanup.mockResolvedValue({
      deleted_count: 1,
      freed_bytes: 1024,
      failed_files: [],
    });

    const wrapper = mount(ServerLogManagementCard, {
      global: {
        stubs: {
          ConfirmDialog: {
            props: ["show"],
            emits: ["confirm", "cancel"],
            template:
              '<button v-if="show" data-testid="confirm-cleanup" @click="$emit(\'confirm\')">confirm</button>',
          },
        },
      },
    });
    await flushPromises();

    expect(wrapper.text()).toContain("/app/data/logs");
    expect(wrapper.text()).toContain("sub2api.log");

    const retentionInput = wrapper.get("#server-log-retention-days");
    await retentionInput.setValue("-1");
    await wrapper.get('[data-testid="server-log-save-btn"]').trigger("click");
    expect(mockUpdateSettings).not.toHaveBeenCalled();

    await retentionInput.setValue("14");
    await wrapper.get("#server-log-max-total-size-gb").setValue("20");
    await wrapper.get('[data-testid="server-log-save-btn"]').trigger("click");
    await flushPromises();
    expect(mockUpdateSettings).toHaveBeenCalledWith({
      retention_days: 14,
      max_total_size_gb: 20,
    });

    await wrapper.get('[data-testid="server-log-cleanup-btn"]').trigger("click");
    await wrapper.get('[data-testid="confirm-cleanup"]').trigger("click");
    await flushPromises();
    expect(mockCleanup).toHaveBeenCalledWith({ mode: "by_days", value: 7 });
  });
});
