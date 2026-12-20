// Independent EIP-712 digest construction: no product parser and no hashTypedData helper.
import { concatHex, encodeAbiParameters, keccak256, stringToHex, type Address, type Hex } from "viem";

export function authorizationDigest(data: {
  domain: { name: string; version: string; chainId: number; verifyingContract: string };
  message: { from: string; to: string; value: string; validAfter: string; validBefore: string; nonce: string };
}): Hex {
  const text = (s: string) => keccak256(stringToHex(s));
  const domain = keccak256(
    encodeAbiParameters(
      [{ type: "bytes32" }, { type: "bytes32" }, { type: "bytes32" }, { type: "uint256" }, { type: "address" }],
      [
        text("EIP712Domain(string name,string version,uint256 chainId,address verifyingContract)"),
        text(data.domain.name),
        text(data.domain.version),
        BigInt(data.domain.chainId),
        data.domain.verifyingContract as Address,
      ],
    ),
  );
  const message = keccak256(
    encodeAbiParameters(
      [
        { type: "bytes32" },
        { type: "address" },
        { type: "address" },
        { type: "uint256" },
        { type: "uint256" },
        { type: "uint256" },
        { type: "bytes32" },
      ],
      [
        text("TransferWithAuthorization(address from,address to,uint256 value,uint256 validAfter,uint256 validBefore,bytes32 nonce)"),
        data.message.from as Address,
        data.message.to as Address,
        BigInt(data.message.value),
        BigInt(data.message.validAfter),
        BigInt(data.message.validBefore),
        data.message.nonce as Hex,
      ],
    ),
  );
  return keccak256(concatHex(["0x1901", domain, message]));
}
