import { usdc, type PaymentInput, type SpendRecord } from "../../src/index.js";
import { BASE_SEPOLIA, USDC_BASE_SEPOLIA, PAY_TO } from "../../examples/mock-x402-server.js";

export const NOW = 1_800_000_000_000;
export const HOUR = 3_600_000;
export const input = (o: Partial<PaymentInput> = {}): PaymentInput => ({
  url: "https://api.example.com/x",
  requestUrl: "https://api.example.com/x",
  requestHost: "api.example.com",
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  amount: usdc("0.10"),
  payTo: PAY_TO,
  scheme: "exact",
  maxTimeoutSeconds: 60,
  ...o,
});
export const rec = (o: Partial<SpendRecord> = {}): SpendRecord => ({
  id: Math.random().toString(36),
  createdAt: NOW - HOUR,
  expiresAt: NOW - HOUR + 120_000,
  state: "settled",
  network: BASE_SEPOLIA,
  asset: USDC_BASE_SEPOLIA,
  amount: usdc("1"),
  payTo: PAY_TO,
  scheme: "exact",
  host: "api.example.com",
  url: "https://api.example.com/x",
  ...o,
});
