'use client'

import { useEffect, useState } from 'react'
import { createClient } from '@supabase/supabase-js'

const supabase = createClient(
  process.env.NEXT_PUBLIC_SUPABASE_URL!,
  process.env.NEXT_PUBLIC_SUPABASE_ANON_KEY!
)

export default function Dashboard() {
  const [html, setHtml] = useState('')
  const [rows, setRows] = useState<any[]>([])

  useEffect(() => {
    supabase
      .from('invoices')
      .select('*')
      .then(({ data }) => setRows(data ?? []))
  }, [])

  return (
    <main>
      <h1>Your invoices</h1>
      <div dangerouslySetInnerHTML={{ __html: html }} />
      <ul>{rows.map((r) => <li key={r.id}>{r.amount_cents}</li>)}</ul>
    </main>
  )
}
