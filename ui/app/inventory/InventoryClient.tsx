"use client";

import { useSearchParams } from "next/navigation";

import { CryptoInventoryTab } from "@/components/inventory/crypto/crypto-inventory-tab";
import { InventoryHeader, inventoryTab } from "@/components/inventory/inventory-header";
import { InventoryIndex } from "@/components/inventory/inventory-index";
import { InventoryProvider } from "@/lib/inventory-context";
import { useInventoryUrlScope } from "@/lib/inventory-url-scope";

function AssetsTab() {
  const scope = useInventoryUrlScope();
  return <InventoryProvider {...scope}><InventoryIndex /></InventoryProvider>;
}

export default function InventoryClient() {
  const tab = inventoryTab(useSearchParams().get("tab"));
  if (tab === "assets") return <AssetsTab />;
  return <div className="space-y-5"><InventoryHeader tab={tab} /><CryptoInventoryTab /></div>;
}
