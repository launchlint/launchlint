'use client'

import { useEffect, useState } from 'react'
import { createBrowserClient } from '@supabase/ssr'

const supabase = createBrowserClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!
)

export default function Dashboard() {
  const [rows, setRows] = useState<any[]>([])
  useEffect(() => {
    supabase.from('invoices').select('*').then(({ data }) => setRows(data ?? []))
  }, [])
  return <ul>{rows.map((r) => <li key={r.id}>{r.amount_cents}</li>)}</ul>
}
