#ifndef FIRO_SPARK_KEYS_H
#define FIRO_SPARK_KEYS_H
#include "bech32.h"
#include "f4grumble.h"
#include "params.h"
#include "util.h"
#include "../uint256.h"
#include "ownership_proof.h"
#include "transcript.h"

namespace spark {

using namespace secp_primitives;

template <unsigned Bits>
class SpendKeyT {
public:
	using Scalar = ScalarT<Bits>;
	using Params = ParamsT<Bits>;

	SpendKeyT(const Params* params);
    SpendKeyT(const Params* params, const Scalar& r_);
	const Params* get_params() const;
	const Scalar& get_s1() const;
	const Scalar& get_s2() const;
	const Scalar& get_r() const;

	SpendKeyT(const SpendKeyT&) = default;
    SpendKeyT& operator=(const SpendKeyT& other);
    bool operator==(const SpendKeyT& other) const;

private:
	const Params* params;
	Scalar s1, s2, r;
};

using SpendKey = SpendKeyT<256>;

template <unsigned Bits>
class FullViewKeyT {
public:
	using Scalar = ScalarT<Bits>;
	using GroupElement = GroupElementT<Bits>;
	using Params = ParamsT<Bits>;
	using SpendKey = SpendKeyT<Bits>;

	FullViewKeyT();
    FullViewKeyT(const Params* params);
	FullViewKeyT(const SpendKey& spend_key);
	const Params* get_params() const;
	const Scalar& get_s1() const;
	const Scalar& get_s2() const;
	const GroupElement& get_D() const;
	const GroupElement& get_P2() const;


    ADD_SERIALIZE_METHODS;
    template <typename Stream, typename Operation>
    inline void SerializationOp(Stream& s, Operation ser_action) {
        READWRITE(s1);
        READWRITE(s2);
        READWRITE(D);
        READWRITE(P2);
    }

private:
	const Params* params;
	Scalar s1, s2;
	GroupElement D, P2;
};

using FullViewKey = FullViewKeyT<256>;

template <unsigned Bits>
class IncomingViewKeyT {
public:
	using Scalar = ScalarT<Bits>;
	using GroupElement = GroupElementT<Bits>;
	using Params = ParamsT<Bits>;
	using FullViewKey = FullViewKeyT<Bits>;
	using SparkUtils = SparkUtilsT<Bits>;

	IncomingViewKeyT();
    IncomingViewKeyT(const Params* params);
	IncomingViewKeyT(const FullViewKey& full_view_key);
	const Params* get_params() const;
	const Scalar& get_s1() const;
	const GroupElement& get_P2() const;
	uint64_t get_diversifier(const std::vector<unsigned char>& d) const;

private:
	const Params* params;
	Scalar s1;
	GroupElement P2;
};

using IncomingViewKey = IncomingViewKeyT<256>;

template <unsigned Bits>
class AddressT {
public:
	using Scalar = ScalarT<Bits>;
	using GroupElement = GroupElementT<Bits>;
	using Params = ParamsT<Bits>;
	using SpendKey = SpendKeyT<Bits>;
	using IncomingViewKey = IncomingViewKeyT<Bits>;
	using OwnershipProof = OwnershipProofT<Bits>;
	using SparkUtils = SparkUtilsT<Bits>;
	using Transcript = TranscriptT<Bits>;

    AddressT();
	AddressT(const Params* params);
	AddressT(const IncomingViewKey& incoming_view_key, const uint64_t i);
	const Params* get_params() const;
	const std::vector<unsigned char>& get_d() const;
	const GroupElement& get_Q1() const;
	const GroupElement& get_Q2() const;

	std::string encode(const unsigned char network) const;
	unsigned char decode(const std::string& str);

    Scalar challenge(const Scalar& m, const GroupElement& A, const GroupElement& H) const;
    void prove_own(const Scalar& m,
                   const SpendKey& spend_key,
                   const IncomingViewKey& incomingViewKey,
                   OwnershipProof& proof) const;

    bool verify_own(const Scalar& m,
                    OwnershipProof& proof) const;

	bool operator < (const AddressT &other) const {
		return encode(0) < other.encode(0);
	}

private:
	const Params* params;
	std::vector<unsigned char> d;
	GroupElement Q1, Q2;

	static std::string get_checksum(const std::string data);
};

using Address = AddressT<256>;

}

#endif
