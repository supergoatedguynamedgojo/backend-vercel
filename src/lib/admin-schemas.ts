import { z } from "zod";

export const adminBootstrapSchema = z
  .object({
    username: z
      .string()
      .trim()
      .min(3)
      .max(32)
      .regex(/^[a-zA-Z0-9_-]+$/),
    password: z.string().min(8).max(128),
  })
  .strict();

export const adminLoginSchema = z
  .object({
    username: z
      .string()
      .trim()
      .min(2)
      .max(32)
      .regex(/^[a-zA-Z0-9_-]+$/),
    password: z.string().min(1).max(128),
  })
  .strict();

const durationSecondsSchema = z
  .number()
  .int()
  .min(10)
  .max(86_400)
  .nullable()
  .optional();

export const marketUpdateSchema = z
  .object({
    status: z.enum(["OPEN", "CLOSED"]),
    announcement: z.string().max(240).optional(),
    duration_seconds: durationSecondsSchema,
  })
  .strict();

export const timerUpdateSchema = z
  .object({
    action: z.enum(["set", "extend", "clear"]),
    seconds: z.number().int().min(-3600).max(86_400).optional(),
    open_market: z.boolean().optional(),
  })
  .strict();

export const createRoundSchema = z
  .object({
    title: z.string().trim().min(2).max(80).optional(),
    preset_name: z.string().trim().min(1).max(80).optional(),
    announcement: z.string().max(240).optional(),
    prices: z
      .record(z.string().regex(/^\d+$/), z.number().positive().max(1_000_000))
      .optional(),
    open_immediately: z.boolean().optional(),
    duration_seconds: durationSecondsSchema,
  })
  .strict();

export const activateRoundSchema = z
  .object({
    open_immediately: z.boolean().optional(),
    duration_seconds: durationSecondsSchema,
  })
  .strict();

export const resetRoundsSchema = z
  .object({
    reset_portfolios: z.boolean().optional(),
    open_immediately: z.boolean().optional(),
    prices: z
      .record(z.string().regex(/^\d+$/), z.number().positive().max(1_000_000))
      .optional(),
    duration_seconds: durationSecondsSchema,
  })
  .strict();

export const bulkPricesSchema = z
  .object({
    prices: z.record(
      z.string().regex(/^\d+$/),
      z.number().positive().max(1_000_000),
    ),
    preset_name: z.string().trim().min(1).max(80).optional(),
    open_market: z.boolean().optional(),
    duration_seconds: durationSecondsSchema,
  })
  .strict();

export const companyCreateSchema = z
  .object({
    ticker: z
      .string()
      .trim()
      .min(1)
      .max(10)
      .regex(/^[A-Za-z0-9.-]+$/),
    name: z.string().trim().min(2).max(80),
    sector: z.string().trim().min(2).max(40),
    current_price: z.number().positive().max(1_000_000),
  })
  .strict();

export const companyBulkImportSchema = z
  .object({
    companies: z
      .array(
        z
          .object({
            ticker: z
              .string()
              .trim()
              .min(1)
              .max(10)
              .regex(/^[A-Za-z0-9.-]+$/),
            name: z.string().trim().min(2).max(80),
            sector: z.string().trim().min(2).max(40),
            current_price: z.number().positive().max(1_000_000),
            is_active: z.boolean().optional(),
          })
          .strict(),
      )
      .min(1)
      .max(100),
    update_existing: z.boolean().optional().default(false),
  })
  .strict();

export const companyUpdateSchema = z
  .object({
    ticker: z
      .string()
      .trim()
      .min(1)
      .max(10)
      .regex(/^[A-Za-z0-9.-]+$/)
      .optional(),
    name: z.string().trim().min(2).max(80).optional(),
    sector: z.string().trim().min(2).max(40).optional(),
    current_price: z.number().positive().max(1_000_000).optional(),
    is_active: z.boolean().optional(),
  })
  .strict();

export const presetCreateSchema = z
  .object({
    name: z.string().trim().min(2).max(60),
    description: z.string().trim().max(200).optional(),
    prices: z.record(
      z.string().regex(/^\d+$/),
      z.number().positive().max(1_000_000),
    ),
  })
  .strict();

export const presetUpdateSchema = z
  .object({
    name: z.string().trim().min(2).max(60).optional(),
    description: z.string().trim().max(200).optional(),
    prices: z
      .record(z.string().regex(/^\d+$/), z.number().positive().max(1_000_000))
      .optional(),
  })
  .strict();

export const createTeamSchema = z
  .object({
    team_code: z
      .string()
      .trim()
      .min(2)
      .max(24)
      .regex(/^[A-Za-z0-9_-]+$/),
    name: z.string().trim().min(2).max(60),
    password: z.string().min(6).max(128),
    starting_fund: z.number().min(0).max(10_000_000).optional(),
  })
  .strict();

export const bulkCreateTeamsSchema = z
  .object({
    teams: z
      .array(
        z
          .object({
            team_code: z
              .string()
              .trim()
              .min(2)
              .max(24)
              .regex(/^[A-Za-z0-9_-]+$/),
            name: z.string().trim().min(2).max(60),
            starting_fund: z.number().min(0).max(10_000_000).optional(),
            password: z
              .string()
              .min(6)
              .max(128)
              .refine(
                (val) => val.trim().length >= 6,
                "Password must contain at least 6 non-whitespace characters.",
              )
              .optional(),
          })
          .strict(),
      )
      .min(1)
      .max(100),
    password_length: z.number().int().min(8).max(24).optional().default(10),
    default_password: z
      .string()
      .min(6)
      .max(128)
      .refine(
        (val) => val.trim().length >= 6,
        "Default password must contain at least 6 non-whitespace characters.",
      )
      .optional(),
    skip_duplicates: z.boolean().optional().default(true),
  })
  .strict();

export const bulkFundsSchema = z
  .object({
    team_ids: z.array(z.number().int().positive()).min(1).max(500).optional(),
    all: z.boolean().optional(),
    mode: z.enum(["add", "subtract", "set"]),
    amount: z.number().finite().min(0).max(100_000_000),
    also_update_starting: z.boolean().optional().default(false),
  })
  .strict();

export const bulkLogoutSchema = z
  .object({
    team_ids: z.array(z.number().int().positive()).min(1).max(500).optional(),
    all: z.boolean().optional(),
  })
  .strict();

export const bulkResetPasswordsSchema = z
  .object({
    team_ids: z.array(z.number().int().positive()).min(1).max(100),
    password_length: z.number().int().min(8).max(24).optional().default(10),
  })
  .strict();

export const bulkDeleteTeamsSchema = z
  .object({
    team_ids: z.array(z.number().int().positive()).min(1).max(500).optional(),
    all: z.boolean().optional(),
  })
  .strict()
  .refine(
    (v) =>
      (v.all === true && v.team_ids === undefined) ||
      (!v.all && v.team_ids !== undefined && v.team_ids.length > 0),
    {
      message: "Provide either team_ids or all: true (not both).",
    },
  );

export const updateFundsSchema = z
  .object({
    cash_balance: z.number().min(0).max(100_000_000),
    starting_fund: z.number().min(0).max(100_000_000).optional(),
  })
  .strict();

export const globalFundSchema = z
  .object({
    starting_fund: z.number().min(0).max(100_000_000),
    reset_cash_to_starting: z.boolean().optional(),
  })
  .strict();

export const resetPasswordSchema = z
  .object({
    new_password: z.string().min(6).max(128),
  })
  .strict();

export const createModeratorSchema = z
  .object({
    username: z
      .string()
      .trim()
      .min(3)
      .max(32)
      .regex(/^[a-zA-Z0-9_-]+$/),
    password: z.string().min(8).max(128),
  })
  .strict();

export const quietModeAdminSchema = z
  .object({
    action: z.enum(["start", "extend", "update", "regenerate", "stop"]),
    duration_seconds: z.number().int().min(-3600).max(86_400).optional(),
    message: z.string().trim().max(300).optional(),
  })
  .strict();

export const broadcastAdminSchema = z
  .object({
    action: z.enum(["start", "extend", "update", "stop"]),
    duration_seconds: z.number().int().min(-3600).max(86_400).nullable().optional(),
    message: z.string().max(300).optional(),
  })
  .strict();

export const adminTradesQuerySchema = z
  .object({
    limit: z.coerce.number().int().min(1).max(200).optional(),
    offset: z.coerce.number().int().min(0).max(1_000_000).optional(),
    round_number: z.coerce.number().int().min(1).max(10_000).optional(),
    round_id: z.coerce.number().int().min(1).max(1_000_000).optional(),
    side: z.enum(["BUY", "SELL"]).optional(),
    company_id: z.coerce.number().int().min(1).max(1_000_000).optional(),
    min_value: z.coerce.number().finite().min(0).max(1_000_000_000).optional(),
    search: z.string().trim().max(80).optional(),
  })
  .strict();
