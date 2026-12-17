import test from 'node:test';
import assert from 'node:assert/strict';
import {
  calculatePortfolioSummary,
  computePriceDelta,
  validateTradeOrder,
  type CompanyRecord,
  type HoldingRecord,
  type TradeRecord,
} from './trading.js';

test('validateTradeOrder blocks trades when market is CLOSED', () => {
  const res = validateTradeOrder({
    side: 'BUY',
    shares: 5,
    cashBalance: 10000,
    ownedShares: 0,
    avgBuyPrice: 0,
    price: 100,
    marketStatus: 'CLOSED',
  });
  assert.equal(res.ok, false);
});

test('validateTradeOrder prevents fractional shares and overdrafts', () => {
  const fractional = validateTradeOrder({
    side: 'BUY',
    shares: 2.5,
    cashBalance: 10000,
    ownedShares: 0,
    avgBuyPrice: 0,
    price: 100,
    marketStatus: 'OPEN',
  });
  assert.equal(fractional.ok, false);

  const overdraft = validateTradeOrder({
    side: 'BUY',
    shares: 101,
    cashBalance: 10000,
    ownedShares: 0,
    avgBuyPrice: 0,
    price: 100,
    marketStatus: 'OPEN',
  });
  assert.equal(overdraft.ok, false);
});

test('validateTradeOrder computes weighted average buy price and realized P&L accurately', () => {
  const buy1 = validateTradeOrder({
    side: 'BUY',
    shares: 10,
    cashBalance: 10000,
    ownedShares: 0,
    avgBuyPrice: 0,
    price: 100,
    marketStatus: 'OPEN',
  });
  assert.equal(buy1.ok, true);
  if (!buy1.ok) return;

  const buy2 = validateTradeOrder({
    side: 'BUY',
    shares: 10,
    cashBalance: buy1.nextCash,
    ownedShares: buy1.nextShares,
    avgBuyPrice: buy1.nextAvgBuyPrice,
    price: 150,
    marketStatus: 'OPEN',
  });
  assert.equal(buy2.ok, true);
  if (!buy2.ok) return;
  assert.equal(buy2.nextAvgBuyPrice, 125);

  const sell1 = validateTradeOrder({
    side: 'SELL',
    shares: 8,
    cashBalance: buy2.nextCash,
    ownedShares: buy2.nextShares,
    avgBuyPrice: buy2.nextAvgBuyPrice,
    price: 175,
    marketStatus: 'OPEN',
  });
  assert.equal(sell1.ok, true);
  if (!sell1.ok) return;
  assert.equal(sell1.realizedPnl, 400);
});

test('calculatePortfolioSummary computes equity, unrealized, and realized P&L', () => {
  const companies: CompanyRecord[] = [
    {
      id: 1,
      ticker: 'NVX',
      name: 'Nova Compute',
      sector: 'Technology',
      current_price: 200,
      previous_price: 150,
      is_active: 1,
    },
  ];
  const holdings: HoldingRecord[] = [{ company_id: 1, shares: 10, avg_buy_price: 125 }];
  const trades: TradeRecord[] = [
    {
      id: 1,
      team_id: 1,
      company_id: 1,
      round_id: 1,
      side: 'BUY',
      shares: 20,
      price_at_trade: 125,
      total_amount: 2500,
      realized_pnl: 0,
      created_at: '2026-12-03T10:00:00Z',
    },
    {
      id: 2,
      team_id: 1,
      company_id: 1,
      round_id: 1,
      side: 'SELL',
      shares: 10,
      price_at_trade: 165,
      total_amount: 1650,
      realized_pnl: 400,
      created_at: '2026-12-03T10:05:00Z',
    },
  ];

  const summary = calculatePortfolioSummary({
    cashBalance: 9150,
    startingFund: 10000,
    holdings,
    companies,
    trades,
  });

  assert.equal(summary.total_equity, 11150);
  assert.equal(summary.unrealized_pnl, 750);
  assert.equal(summary.realized_pnl, 400);
  assert.equal(summary.total_pnl, 1150);
  assert.equal(computePriceDelta(200, 150).direction, 'up');
});
