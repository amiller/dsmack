// SPDX-License-Identifier: MIT
pragma solidity ^0.8.21;
import {AppleEndorsements} from "../src/AppleEndorsements.sol";
import {EndorsementFixture as EF} from "./EndorsementFixture.sol";
import {Test} from "forge-std/Test.sol";
import {MacAppAttestV1} from "../src/MacAppAttestV1.sol";
import {P256Verifier} from "./P256Verifier.sol";
import {AppleAuthData} from "../src/AppleAuthData.sol";
import {AppleLeaf} from "../src/AppleLeaf.sol";
import {StrictDER} from "../src/StrictDER.sol";
import {AppleAttestZK,IAppleAttestVerifier} from "../src/AppleAttestZK.sol";
import {MacAppAttestZKV1} from "../src/MacAppAttestZKV1.sol";
contract VersionParser {
    function parse(bytes memory v) external pure returns(uint32){
        bytes memory b=abi.encodePacked(hex"04",uint8(v.length+8),hex"30",uint8(v.length+6),hex"bf8a78",uint8(v.length+2),hex"04",uint8(v.length),v);
        return AppleLeaf.osVersion(b,StrictDER.node(b,0,b.length));
    }
}
contract AcceptAll is IAppleAttestVerifier {function verify(bytes calldata,bytes32[] calldata) external pure returns(bool){return true;}}
contract MacAppAttestV1Test is Test {
    MacAppAttestV1 adapter;bytes cert;bytes auth;bytes clientData;bytes32 kid;string fixture;
    function setUp() public {vm.warp(1789567200);load("fixtures/real-apple.json",3,false);}
    function load(string memory path,uint32 category,bool ios) internal {
        fixture=vm.readFile(path);
        cert=vm.parseJsonBytes(fixture,".cert");auth=vm.parseJsonBytes(fixture,".auth");clientData=vm.parseJsonBytes(fixture,".clientData");kid=vm.parseJsonBytes32(fixture,".kid");
        bytes memory guid=vm.parseJsonBytes(fixture,".aaguid");bytes16 aaguid;assembly{aaguid:=mload(add(guid,32))}
        adapter=new MacAppAttestV1(new AppleEndorsements(),address(this),vm.parseJsonBytes32(fixture,".appHash"),vm.parseJsonBytes32(fixture,".cdhash"),aaguid,category,ios);adapter.endorsements().endorseIntermediate(vm.readFileBinary("fixtures/apple-intermediate.der"));
        P256Verifier p=new P256Verifier();vm.etch(address(0x100),address(p).code);
    }
    function fresh() internal {vm.warp(1789588800);load("fixtures/fresh-apple.json",3,false);adapter.enroll(cert,auth,clientData,EF.id());}
    function iphone() internal {vm.warp(1790200000);load("fixtures/iphone-apple.json",5,true);}
    function assertion(string memory name) internal view returns(bytes32 context,bytes memory proof){
        context=sha256(vm.parseJsonBytes(fixture,string.concat(".",name,".context")));
        proof=abi.encode(kid,vm.parseJsonBytes(fixture,string.concat(".",name,".auth")),uint256(vm.parseJsonBytes32(fixture,string.concat(".",name,".r"))),uint256(vm.parseJsonBytes32(fixture,string.concat(".",name,".s"))));
    }
    function test_EmptyPolicy() public {
        AppleEndorsements e=adapter.endorsements();
        vm.expectRevert("empty policy");new MacAppAttestV1(e,address(this),bytes32(0),bytes32(uint256(1)),hex"61707061747465737400000000000000",3,false);
        vm.expectRevert("empty policy");new MacAppAttestV1(e,address(this),bytes32(uint256(1)),bytes32(0),hex"61707061747465737400000000000000",3,false);
    }
    function test_FreshHardwareAssertionsAndModifiedCode() public {
        fresh();(bytes32 context,bytes memory proof)=assertion("assert");assertEq(adapter.verify(context,proof),kid);
        vm.expectRevert("assertion replay");adapter.verify(context,proof);
        (context,proof)=assertion("modified");vm.expectRevert("current CDHash");adapter.verify(context,proof);
        (context,proof)=assertion("restored");assertEq(adapter.verify(context,proof),kid);
        (,,,uint32 count,,,)=adapter.keys(kid);assertEq(count,3);
    }
    function test_FreshHardwareWrongContextRejected() public {
        fresh();(bytes32 context,bytes memory proof)=assertion("assert");
        vm.expectRevert("assertion signature");adapter.verify(context^bytes32(uint256(1)),proof);
        (,,,uint32 count,,,)=adapter.keys(kid);assertEq(count,0);
    }
    function test_FreshHardwareCannotResetCounterByReenrolling() public {
        fresh();vm.expectRevert("already enrolled");adapter.enroll(cert,auth,clientData,EF.id());
    }
    function test_RealAppleEnrollment() public {assertEq(adapter.enroll(cert,auth,clientData,EF.id()),kid);(,,,,bool enrolled,,)=adapter.keys(kid);assertTrue(enrolled);}
    function test_ExpiredCertificateRejected() public {vm.warp(1790000000);vm.expectRevert("certificate validity");adapter.enroll(cert,auth,clientData,EF.id());}
    function test_WrongNonceRejected() public {vm.expectRevert("certificate nonce");adapter.enroll(cert,auth,hex"00",EF.id());}
    function test_TamperedSignatureRejected() public {cert[cert.length-1]^=0x01;vm.expectRevert("Apple certificate signature");adapter.enroll(cert,auth,clientData,EF.id());}
    function test_TrailingCertificateRejected() public {vm.expectRevert("certificate trailing");adapter.enroll(bytes.concat(cert,hex"00"),auth,clientData,EF.id());}
    function test_CounterCannotBeConsumedByUntrustedCaller() public {vm.prank(address(99));vm.expectRevert("registry only");adapter.verify(bytes32(0),"");}
    function test_WrongValidationCategoryRejected() public {
        bytes memory guid=vm.parseJsonBytes(fixture,".aaguid");bytes16 aaguid;assembly{aaguid:=mload(add(guid,32))}
        MacAppAttestV1 other=new MacAppAttestV1(new AppleEndorsements(),address(this),vm.parseJsonBytes32(fixture,".appHash"),vm.parseJsonBytes32(fixture,".cdhash"),aaguid,4,false);other.endorsements().endorseIntermediate(vm.readFileBinary("fixtures/apple-intermediate.der"));
        vm.expectRevert("validation category");other.enroll(cert,auth,clientData,EF.id());
    }
    function test_IPhoneEnrollmentAndAssertions() public {
        iphone();assertEq(adapter.enroll(cert,auth,clientData,EF.id()),kid);
        (bytes32 context,bytes memory proof)=assertion("assert");assertEq(adapter.verify(context,proof),kid);
        (context,proof)=assertion("modified");vm.expectRevert("current CDHash");adapter.verify(context,proof);
        (,,,uint32 count,,,)=adapter.keys(kid);assertEq(count,1);
    }
    function test_IPhoneTamperedCDHashRejected() public {
        iphone();adapter.enroll(cert,auth,clientData,EF.id());
        (bytes32 context,)=assertion("assert");bytes memory a=vm.parseJsonBytes(fixture,".assert.auth");a[70]^=0x01;
        bytes memory proof=abi.encode(kid,a,uint256(vm.parseJsonBytes32(fixture,".assert.r")),uint256(vm.parseJsonBytes32(fixture,".assert.s")));
        vm.expectRevert("current CDHash");adapter.verify(context,proof);
    }
    function test_IPhoneEvidenceRejectedUnderMacACL() public {
        iphone();bytes memory guid=vm.parseJsonBytes(fixture,".aaguid");bytes16 aaguid;assembly{aaguid:=mload(add(guid,32))}
        MacAppAttestV1 mac=new MacAppAttestV1(new AppleEndorsements(),address(this),vm.parseJsonBytes32(fixture,".appHash"),vm.parseJsonBytes32(fixture,".cdhash"),aaguid,5,false);mac.endorsements().endorseIntermediate(vm.readFileBinary("fixtures/apple-intermediate.der"));
        vm.expectRevert("key ACL");mac.enroll(cert,auth,clientData,EF.id());
    }
    function test_MacEvidenceRejectedUnderIOSACL() public {
        bytes memory guid=vm.parseJsonBytes(fixture,".aaguid");bytes16 aaguid;assembly{aaguid:=mload(add(guid,32))}
        MacAppAttestV1 ios=new MacAppAttestV1(new AppleEndorsements(),address(this),vm.parseJsonBytes32(fixture,".appHash"),vm.parseJsonBytes32(fixture,".cdhash"),aaguid,3,true);ios.endorsements().endorseIntermediate(vm.readFileBinary("fixtures/apple-intermediate.der"));
        vm.expectRevert("key ACL");ios.enroll(cert,auth,clientData,EF.id());
    }
    function live() internal {vm.warp(1792540800);load("fixtures/live-apple.json",3,false);}
    function version(bytes32 k) internal view returns(uint32 v,uint64 at){(,,,,,v,at)=adapter.keys(k);}
    function at(bytes memory pattern) internal view returns(uint256 i){
        for(;i+pattern.length<=cert.length;i++)if(keccak256(StrictDER.slice(cert,i,i+pattern.length))==keccak256(pattern))return i;
        revert("pattern");
    }
    function test_OSVersionParsing() public {
        VersionParser p=new VersionParser();
        assertEq(p.parse("27.0"),270000);assertEq(p.parse("27.3"),270300);assertEq(p.parse("26.7.4"),260704);assertEq(p.parse("27"),270000);assertEq(p.parse("99.99.99"),999999);
        string[8] memory bad=["27.100","1.2.3.4","27.","","27..1",".27","27.x","123.0"];
        for(uint256 i;i<bad.length;i++){vm.expectRevert("OS version");p.parse(bytes(bad[i]));}
    }
    function test_LeafOSVersionRecorded() public {
        live();adapter.enroll(cert,auth,clientData,EF.id());(uint32 v,uint64 t)=version(kid);assertEq(v,270000);assertEq(t,block.timestamp);
        iphone();adapter.enroll(cert,auth,clientData,EF.id());(v,)=version(kid);assertEq(v,270200);
    }
    function test_MinOSVersionAtEnroll() public {
        live();adapter.setPolicy(270300,0);vm.expectRevert("OS version");adapter.enroll(cert,auth,clientData,EF.id());
        adapter.setPolicy(270000,0);assertEq(adapter.enroll(cert,auth,clientData,EF.id()),kid);
    }
    function test_RaisedFloorRetiresEnrolledKey() public {
        live();adapter.setPolicy(270000,0);adapter.enroll(cert,auth,clientData,EF.id());
        (bytes32 context,bytes memory proof)=assertion("a1");assertEq(adapter.verify(context,proof),kid);
        adapter.setPolicy(270001,0);(context,proof)=assertion("a2");vm.expectRevert("key validity");adapter.verify(context,proof);
        adapter.setPolicy(270000,0);assertEq(adapter.verify(context,proof),kid);
    }
    function test_MaxKeyAge() public {
        live();adapter.setPolicy(0,1 hours);adapter.enroll(cert,auth,clientData,EF.id());
        vm.warp(block.timestamp+1 hours);(bytes32 context,bytes memory proof)=assertion("a1");assertEq(adapter.verify(context,proof),kid);
        vm.warp(block.timestamp+1);(context,proof)=assertion("a2");vm.expectRevert("key validity");adapter.verify(context,proof);
        adapter.setPolicy(0,0);assertEq(adapter.verify(context,proof),kid);
    }
    function test_PolicyOwnerOnly() public {vm.prank(address(99));vm.expectRevert("owner");adapter.setPolicy(1,1);}
    function test_MissingOSVersionRejected() public {
        live();cert[at(hex"2a864886f763640807")+8]=0x09;vm.expectRevert("missing certificate extension");adapter.enroll(cert,auth,clientData,EF.id());
    }
    function test_MalformedOSVersionRejected() public {
        live();cert[at(hex"bf8a7806040432372e30")+9]="x";vm.expectRevert("OS version");adapter.enroll(cert,auth,clientData,EF.id());
    }
    function test_ZKEnrollmentHasNoOSVersion() public {
        live();bytes16 guid=bytes16(vm.parseJsonBytes(fixture,".aaguid"));
        MacAppAttestZKV1 zk=new MacAppAttestZKV1(new AppleEndorsements(),address(this),vm.parseJsonBytes32(fixture,".appHash"),vm.parseJsonBytes32(fixture,".cdhash"),guid,3,false,new AcceptAll());
        zk.endorsements().endorseIntermediate(vm.readFileBinary("fixtures/apple-intermediate.der"));
        AppleLeaf.Parsed memory leaf=AppleLeaf.parse(cert,zk.endorsements().get(EF.id()).subject,sha256(abi.encodePacked(auth,sha256(clientData))),zk.keyACL());
        AppleAttestZK.PublicValues memory p=AppleAttestZK.PublicValues(vm.parseJsonBytes32(fixture,".appHash"),vm.parseJsonBytes32(fixture,".cdhash"),sha256(clientData),leaf.x,leaf.y,uint64(block.timestamp),leaf.expires,guid,3,zk.keyACLSHA256());
        zk.setPolicy(1,0);vm.expectRevert("OS version");zk.enrollLeafProof("",clientData,p,EF.key(),EF.id());
        zk.setPolicy(0,0);assertEq(zk.enrollLeafProof("",clientData,p,EF.key(),EF.id()),kid);(,,,,,uint32 v,)=zk.keys(kid);assertEq(v,0);
    }
}
