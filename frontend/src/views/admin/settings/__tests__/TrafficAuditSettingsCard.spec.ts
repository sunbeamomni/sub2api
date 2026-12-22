import { flushPromises, mount } from "@vue/test-utils";
import { beforeEach, describe, expect, it, vi } from "vitest";
import TrafficAuditSettingsCard from "../TrafficAuditSettingsCard.vue";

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

const mockGet = vi.fn();
const mockUpdate = vi.fn();
vi.mock("@/api", () => ({
  adminAPI: {
    settings: {
      getTrafficAuditSettings: (...args: unknown[]) => mockGet(...args),
      updateTrafficAuditSettings: (...args: unknown[]) => mockUpdate(...args),
    },
  },
}));

describe("TrafficAuditSettingsCard", () => {
  beforeEach(() => {
    mockGet.mockReset();
    mockUpdate.mockReset();
    mockShowSuccess.mockReset();
    mockShowError.mockReset();
  });

  it("loads settings, rejects negative retention, and saves valid limits", async () => {
    mockGet.mockResolvedValue({
      enabled: false,
      retention_days: 30,
      max_file_size_mb: 0,
      max_total_size_gb: 0,
      available: true,
      audit_dir: "/app/data/logs/traffic-audit",
      node: "node-1",
      file_count: 2,
      total_size: 4096,
    });
    mockUpdate.mockResolvedValue({
      enabled: true,
      retention_days: 14,
      max_file_size_mb: 512,
      max_total_size_gb: 200,
      available: true,
      audit_dir: "/app/data/logs/traffic-audit",
      node: "node-1",
      file_count: 2,
      total_size: 4096,
    });

    const wrapper = mount(TrafficAuditSettingsCard, {
      global: {
        stubs: {
          Toggle: {
            props: ["modelValue"],
            emits: ["update:modelValue"],
            template:
              '<input type="checkbox" :checked="modelValue" @change="$emit(\'update:modelValue\', $event.target.checked)" />',
          },
        },
      },
    });
    await flushPromises();

    expect(wrapper.text()).toContain("/app/data/logs/traffic-audit");
    expect(wrapper.text()).toContain("node-1");

    const retentionInput = wrapper.get("#traffic-audit-retention-days");
    await retentionInput.setValue("-1");
    await wrapper.get('[data-testid="traffic-audit-save-btn"]').trigger("click");
    expect(mockUpdate).not.toHaveBeenCalled();
    expect(retentionInput.attributes("aria-invalid")).toBe("true");

    await wrapper
      .get('[data-testid="traffic-audit-enabled-toggle"]')
      .setValue(true);
    await retentionInput.setValue("14");
    await wrapper.get("#traffic-audit-max-file-size-mb").setValue("512");
    await wrapper.get("#traffic-audit-max-total-size-gb").setValue("200");
    await wrapper.get('[data-testid="traffic-audit-save-btn"]').trigger("click");
    await flushPromises();

    expect(mockUpdate).toHaveBeenCalledWith({
      enabled: true,
      retention_days: 14,
      max_file_size_mb: 512,
      max_total_size_gb: 200,
    });
    expect(mockShowSuccess).toHaveBeenCalledTimes(1);
  });
});
