import { NextResponse } from 'next/server'
import { admin } from '@/lib/db'

export async function POST(req: Request) {
  const body = await req.json()
  const { data, error } = await admin.from('invoices').insert(body).select()
  if (error) return NextResponse.json({ error: error.message }, { status: 400 })
  return NextResponse.json({ invoice: data?.[0] })
}
