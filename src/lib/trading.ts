export type MarketStatus = 'OPEN' | 'CLOSED';
export type TradeSide = 'BUY' | 'SELL';

export interface CompanyRecord {
  id: number;
  ticker: string;
  name: string;
  sector: string;
  current_price: number;
  previous_price: number;
  is_active: number;
}

export interface HoldingRecord {
  company_id: number;
  shares: number;
  avg_buy_price: number;
}

export interface TradeRecord {
  id: number;
  team_id: number;
  company_id: number;
  round_id?: number;
  round_number?: number;
  round_title?: string;
  ticker?: string;
  company_name?: string;
  side: TradeSide;
  shares: number;
  price_at_trade: number;
  total_amount: number;
  realized_pnl: number;
  created_at: string;
}

export interface EnrichedHolding {
  company_id: number;
  ticker: string;
  name: string;
  sector: string;
  shares: number;
  avg_buy_price: number;
  current_price: number;
  market_value: number;
  cost_basis: number;
  unrealized_pnl: number;
  unrealized_pnl_pct: number;
}

export interface PortfolioSummary {
  cash_balance: number;
  starting_fund: number;
  holdings_value: number;
  total_equity: number;
  unrealized_pnl: number;
  realized_pnl: number;
  total_pnl: number;
  total_pnl_pct: number;
  total_buy_volume: number;
  total_sell_volume: number;
  holdings: EnrichedHolding[];
}

export function roundCurrency(value: number): number {
  return Math.round((value + Number.EPSILON) * 100) / 100;
}

export function computePriceDelta(currentPrice: number, previousPrice: number): {
  diff: number;
  pct: number;
  direction: 'up' | 'down' | 'flat';
} {
  const diff = roundCurrency(currentPrice - previousPrice);
  const pct = previousPrice > 0 ? roundCurrency((diff / previousPrice) * 100) : 0;
  const direction = diff > 0 ? 'up' : diff < 0 ? 'down' : 'flat';
  return { diff, pct, direction };
}

export function validateTradeOrder(params: {
  side: TradeSide;
  shares: number;
  cashBalance: number;
  ownedShares: number;
  avgBuyPrice: number;
  price: number;
  marketStatus: MarketStatus;
}):
  | {
      ok: true;
      totalAmount: number;
      nextCash: number;
      nextShares: number;
      nextAvgBuyPrice: number;
      realizedPnl: number;
    }
  | {
      ok: false;
      error: string;
    } {
  const { side, shares, cashBalance, ownedShares, avgBuyPrice, price, marketStatus } = params;

  if (marketStatus !== 'OPEN') {
    return { ok: false, error: 'Market is currently paused. Trading resumes when opened.' };
  }
  if (!Number.isInteger(shares) || shares <= 0) {
    return { ok: false, error: 'Share quantity must be a positive whole number.' };
  }
  if (!Number.isFinite(price) || price <= 0) {
    return { ok: false, error: 'Invalid asset price.' };
  }

  const totalAmount = roundCurrency(shares * price);

  if (side === 'BUY') {
    if (cashBalance + 1e-6 < totalAmount) {
      return {
        ok: false,
        error: `Insufficient cash. Need ${formatCurrency(totalAmount)}, available ${formatCurrency(cashBalance)}.`,
      };
    }
    const nextCash = Math.max(0, roundCurrency(cashBalance - totalAmount));
    const nextShares = ownedShares + shares;
    const totalCost = ownedShares * avgBuyPrice + totalAmount;
    const nextAvgBuyPrice = nextShares > 0 ? roundCurrency(totalCost / nextShares) : 0;
    return {
      ok: true,
      totalAmount,
      nextCash,
      nextShares,
      nextAvgBuyPrice,
      realizedPnl: 0,
    };
  }

  if (ownedShares < shares) {
    return {
      ok: false,
      error: `Insufficient shares. Trying to sell ${shares}, you own ${ownedShares}.`,
    };
  }

  const nextCash = roundCurrency(cashBalance + totalAmount);
  const nextShares = ownedShares - shares;
  const realizedPnl = roundCurrency((price - avgBuyPrice) * shares);
  const nextAvgBuyPrice = nextShares > 0 ? avgBuyPrice : 0;

  return {
    ok: true,
    totalAmount,
    nextCash,
    nextShares,
    nextAvgBuyPrice,
    realizedPnl,
  };
}

export interface PortfolioTradeTotals {
  realized_pnl: number;
  total_buy_volume: number;
  total_sell_volume: number;
}

export function calculatePortfolioSummary(params: {
  cashBalance: number;
  startingFund: number;
  holdings: HoldingRecord[];
  companies: CompanyRecord[];
  trades: TradeRecord[];
  tradeTotals?: PortfolioTradeTotals;
}): PortfolioSummary {
  const { cashBalance, startingFund, holdings, companies, trades, tradeTotals } = params;
  const companyMap = new Map<number, CompanyRecord>();
  for (const c of companies) {
    companyMap.set(c.id, c);
  }

  const enrichedHoldings: EnrichedHolding[] = [];
  let holdingsValue = 0;
  let unrealizedPnl = 0;

  for (const h of holdings) {
    if (h.shares <= 0) continue;
    const company = companyMap.get(h.company_id);
    if (!company) continue;
    const marketValue = roundCurrency(h.shares * company.current_price);
    const costBasis = roundCurrency(h.shares * h.avg_buy_price);
    const positionUnrealized = roundCurrency(marketValue - costBasis);
    const positionUnrealizedPct =
      costBasis > 0 ? roundCurrency((positionUnrealized / costBasis) * 100) : 0;

    holdingsValue = roundCurrency(holdingsValue + marketValue);
    unrealizedPnl = roundCurrency(unrealizedPnl + positionUnrealized);

    enrichedHoldings.push({
      company_id: company.id,
      ticker: company.ticker,
      name: company.name,
      sector: company.sector,
      shares: h.shares,
      avg_buy_price: roundCurrency(h.avg_buy_price),
      current_price: roundCurrency(company.current_price),
      market_value: marketValue,
      cost_basis: costBasis,
      unrealized_pnl: positionUnrealized,
      unrealized_pnl_pct: positionUnrealizedPct,
    });
  }

  enrichedHoldings.sort((a, b) => b.market_value - a.market_value);

  let realizedPnl = 0;
  let totalBuyVolume = 0;
  let totalSellVolume = 0;

  if (tradeTotals) {
    realizedPnl = roundCurrency(tradeTotals.realized_pnl);
    totalBuyVolume = roundCurrency(tradeTotals.total_buy_volume);
    totalSellVolume = roundCurrency(tradeTotals.total_sell_volume);
  } else {
    for (const t of trades) {
      realizedPnl = roundCurrency(realizedPnl + (t.realized_pnl || 0));
      if (t.side === 'BUY') {
        totalBuyVolume = roundCurrency(totalBuyVolume + t.total_amount);
      } else {
        totalSellVolume = roundCurrency(totalSellVolume + t.total_amount);
      }
    }
  }

  const totalEquity = roundCurrency(cashBalance + holdingsValue);
  const totalPnl = roundCurrency(totalEquity - startingFund);
  const totalPnlPct =
    startingFund > 0 ? roundCurrency((totalPnl / startingFund) * 100) : 0;

  return {
    cash_balance: roundCurrency(cashBalance),
    starting_fund: roundCurrency(startingFund),
    holdings_value: holdingsValue,
    total_equity: totalEquity,
    unrealized_pnl: unrealizedPnl,
    realized_pnl: realizedPnl,
    total_pnl: totalPnl,
    total_pnl_pct: totalPnlPct,
    total_buy_volume: totalBuyVolume,
    total_sell_volume: totalSellVolume,
    holdings: enrichedHoldings,
  };
}

export function formatCurrency(amount: number): string {
  const abs = Math.abs(amount);
  const formatted = abs.toLocaleString('en-US', {
    minimumFractionDigits: 2,
    maximumFractionDigits: 2,
  });
  return amount < 0 ? `-$${formatted}` : `$${formatted}`;
}
