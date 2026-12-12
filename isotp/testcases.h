/* SPDX-License-Identifier: (GPL-2.0-only OR BSD-3-Clause) */
/*
 * testcases.h
 *
 * Send feedback to <linux-can@vger.kernel.org>
 *
 */
#include <stdbool.h>
#include <stdio.h>
#include <linux/can.h>
#include <linux/can/isotp.h>

struct isotp_testcase {
	struct sockaddr_can addr;
	struct can_isotp_options opts;
	struct can_isotp_fc_options fcopts;
	struct can_isotp_ll_options llopts;
	struct can_isotp_xl_options xlopts;
};

struct isotp_testcase_description {
	unsigned mtu;	/* N_PDU: CAN_MTU (CC), CANFD_MTU (FD), CANXL_MTU (XL) */
	unsigned sdt;	/* 0: no CAN XL encapsulation, else CiA 611-1 SDT */
	unsigned tx_dl;
	unsigned blocksize;
	bool check_opt;	/* RX_PADDING only (no padding check) */
	bool check_len;	/* CHK_PAD_LEN without RX_PADDING (optimized length) */
	bool check_pad;
	bool extaddr;
	bool brs;
	bool sec;
	bool rrs;
	bool vcid;
};

/*
 * Supported combinations of mtu (N_PDU type) and sdt (CAN XL encapsulation):
 *
 * CAN_MTU   : sdt 0 (CAN CC) or CAN_CIA_CC_TUNNEL_SDT (6) with tx_dl 8
 * CANFD_MTU : sdt 0 (CAN FD) or CAN_CIA_FD_TUNNEL_SDT (7) with a CAN FD tx_dl
 * CANXL_MTU : CAN_CIA_ISO15765_2_SDT (9) with tx_dl >= 8 (no padding)
 *
 * New test cases are appended to keep the existing test case numbers.
 */

const struct isotp_testcase_description tcd [] = {
	{ /* CC 8 */
		.mtu = CAN_MTU,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
	},
	{
		.mtu = CAN_MTU,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = false,
		.extaddr = false,
	},
	{
		.mtu = CAN_MTU,
		.tx_dl = 8,
		.blocksize = 9,
		.check_opt = true,
		.check_pad = true,
		.extaddr = false,
	},
	{
		.mtu = CAN_MTU,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
	},
	{
		.mtu = CAN_MTU,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = false,
		.extaddr = true,
	},
	{
		.mtu = CAN_MTU,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = true,
		.extaddr = true,
	},
	{ /* FD 8 */
		.mtu = CANFD_MTU,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = false,
		.extaddr = false,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = true,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = false,
		.extaddr = true,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = true,
		.extaddr = true,
		.brs = true,
	},
	{ /* FD 12 */
		.mtu = CANFD_MTU,
		.tx_dl = 12,
		.blocksize = 9,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 12,
		.check_opt = true,
		.check_pad = false,
		.extaddr = false,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 12,
		.check_opt = true,
		.check_pad = true,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 12,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 12,
		.check_opt = true,
		.check_pad = false,
		.extaddr = true,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 12,
		.check_opt = true,
		.check_pad = true,
		.extaddr = true,
		.brs = true,
	},
	{ /* FD 16 */
		.mtu = CANFD_MTU,
		.tx_dl = 16,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 16,
		.check_opt = true,
		.check_pad = false,
		.extaddr = false,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 16,
		.check_opt = true,
		.check_pad = true,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 16,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 16,
		.check_opt = true,
		.check_pad = false,
		.extaddr = true,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 16,
		.check_opt = true,
		.check_pad = true,
		.extaddr = true,
		.brs = true,
	},
	{ /* FD 64 */
		.mtu = CANFD_MTU,
		.tx_dl = 64,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 64,
		.check_opt = true,
		.check_pad = false,
		.extaddr = false,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 64,
		.check_opt = true,
		.check_pad = true,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 64,
		.blocksize = 9,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 64,
		.check_opt = true,
		.check_pad = false,
		.extaddr = true,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 64,
		.check_opt = true,
		.check_pad = true,
		.extaddr = true,
		.brs = true,
	},
	{ /* CC 8 in SDT 6 */
		.mtu = CAN_MTU,
		.sdt = CAN_CIA_CC_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
	},
	{
		.mtu = CAN_MTU,
		.sdt = CAN_CIA_CC_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = false,
		.extaddr = false,
	},
	{
		.mtu = CAN_MTU,
		.sdt = CAN_CIA_CC_TUNNEL_SDT,
		.tx_dl = 8,
		.blocksize = 9,
		.check_opt = true,
		.check_pad = true,
		.extaddr = false,
	},
	{
		.mtu = CAN_MTU,
		.sdt = CAN_CIA_CC_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
	},
	{
		.mtu = CAN_MTU,
		.sdt = CAN_CIA_CC_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = false,
		.extaddr = true,
	},
	{
		.mtu = CAN_MTU,
		.sdt = CAN_CIA_CC_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = true,
		.extaddr = true,
	},
	{ /* FD 8 in SDT 7 */
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = false,
		.extaddr = false,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = true,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = false,
		.extaddr = true,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 8,
		.check_opt = true,
		.check_pad = true,
		.extaddr = true,
		.brs = true,
	},
	{ /* FD 12 in SDT 7 */
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 12,
		.blocksize = 9,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 12,
		.check_opt = true,
		.check_pad = false,
		.extaddr = false,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 12,
		.check_opt = true,
		.check_pad = true,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 12,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 12,
		.check_opt = true,
		.check_pad = false,
		.extaddr = true,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 12,
		.check_opt = true,
		.check_pad = true,
		.extaddr = true,
		.brs = true,
	},
	{ /* FD 16 in SDT 7 */
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 16,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 16,
		.check_opt = true,
		.check_pad = false,
		.extaddr = false,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 16,
		.check_opt = true,
		.check_pad = true,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 16,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 16,
		.check_opt = true,
		.check_pad = false,
		.extaddr = true,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 16,
		.check_opt = true,
		.check_pad = true,
		.extaddr = true,
		.brs = true,
	},
	{ /* FD 64 in SDT 7 */
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 64,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 64,
		.check_opt = true,
		.check_pad = false,
		.extaddr = false,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 64,
		.check_opt = true,
		.check_pad = true,
		.extaddr = false,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 64,
		.blocksize = 9,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.brs = true,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 64,
		.check_opt = true,
		.check_pad = false,
		.extaddr = true,
		.brs = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 64,
		.check_opt = true,
		.check_pad = true,
		.extaddr = true,
		.brs = true,
	},
	{ /* XL 8 */
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.sec = true,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 8,
		.blocksize = 9,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.sec = false,
		.rrs = true,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.sec = true,
		.rrs = true,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.sec = false,
		.rrs = false,
		.vcid = true,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 8,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.sec = true,
		.rrs = false,
		.vcid = true,
	},
	{ /* XL 9 */
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 9,
		.extaddr = false,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 9,
		.extaddr = true,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 9,
		.extaddr = false,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 9,
		.extaddr = true,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{ /* XL 16 */
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 16,
		.extaddr = false,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 16,
		.extaddr = true,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 16,
		.extaddr = false,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 16,
		.extaddr = true,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{ /* XL 20 */
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 20,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 20,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 20,
		.check_opt = false,
		.check_pad = false,
		.extaddr = false,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 20,
		.check_opt = false,
		.check_pad = false,
		.extaddr = true,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{ /* XL 64 */
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 64,
		.extaddr = false,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 64,
		.extaddr = true,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 64,
		.extaddr = false,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 64,
		.extaddr = true,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{ /* XL 256 */
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 256,
		.extaddr = false,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 256,
		.blocksize = 9,
		.extaddr = true,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 256,
		.extaddr = false,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 256,
		.extaddr = true,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{ /* XL 257 */
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 257,
		.extaddr = false,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 257,
		.extaddr = true,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 257,
		.extaddr = false,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 257,
		.extaddr = true,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{ /* XL 2047 */
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 2047,
		.extaddr = false,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 2047,
		.blocksize = 9,
		.extaddr = true,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 2047,
		.blocksize = 1,
		.extaddr = false,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 2047,
		.blocksize = 2,
		.extaddr = true,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{ /* XL 2048 */
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 2048,
		.extaddr = false,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 2048,
		.extaddr = true,
		.sec = false,
		.rrs = false,
		.vcid = false,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 2048,
		.extaddr = false,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{
		.mtu = CANXL_MTU,
		.sdt = CAN_CIA_ISO15765_2_SDT,
		.tx_dl = 2048,
		.extaddr = true,
		.sec = true,
		.rrs = true,
		.vcid = true,
	},
	{ /* CC 8 optimized length */
		.mtu = CAN_MTU,
		.tx_dl = 8,
		.check_len = true,
		.extaddr = false,
	},
	{
		.mtu = CAN_MTU,
		.tx_dl = 8,
		.check_len = true,
		.extaddr = true,
	},
	{ /* CC 8 in SDT 6 optimized length */
		.mtu = CAN_MTU,
		.sdt = CAN_CIA_CC_TUNNEL_SDT,
		.tx_dl = 8,
		.check_len = true,
		.extaddr = false,
	},
	{
		.mtu = CAN_MTU,
		.sdt = CAN_CIA_CC_TUNNEL_SDT,
		.tx_dl = 8,
		.check_len = true,
		.extaddr = true,
	},
	{ /* FD 8 optimized length */
		.mtu = CANFD_MTU,
		.tx_dl = 8,
		.check_len = true,
		.extaddr = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 8,
		.check_len = true,
		.extaddr = true,
	},
	{ /* FD 12 optimized length */
		.mtu = CANFD_MTU,
		.tx_dl = 12,
		.check_len = true,
		.extaddr = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 12,
		.check_len = true,
		.extaddr = true,
	},
	{ /* FD 16 optimized length */
		.mtu = CANFD_MTU,
		.tx_dl = 16,
		.check_len = true,
		.extaddr = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 16,
		.check_len = true,
		.extaddr = true,
	},
	{ /* FD 64 optimized length */
		.mtu = CANFD_MTU,
		.tx_dl = 64,
		.check_len = true,
		.extaddr = false,
	},
	{
		.mtu = CANFD_MTU,
		.tx_dl = 64,
		.check_len = true,
		.extaddr = true,
	},
	{ /* FD 8 in SDT 7 optimized length */
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 8,
		.check_len = true,
		.extaddr = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 8,
		.check_len = true,
		.extaddr = true,
	},
	{ /* FD 12 in SDT 7 optimized length */
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 12,
		.check_len = true,
		.extaddr = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 12,
		.check_len = true,
		.extaddr = true,
	},
	{ /* FD 16 in SDT 7 optimized length */
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 16,
		.check_len = true,
		.extaddr = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 16,
		.check_len = true,
		.extaddr = true,
	},
	{ /* FD 64 in SDT 7 optimized length */
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 64,
		.check_len = true,
		.extaddr = false,
	},
	{
		.mtu = CANFD_MTU,
		.sdt = CAN_CIA_FD_TUNNEL_SDT,
		.tx_dl = 64,
		.check_len = true,
		.extaddr = true,
	},
};

#define MAXTCD (sizeof(tcd) / sizeof((tcd)[0]))

/* print the CAN XL SDT ('n' for native) and the N_PDU type, e.g. 'nCC' or '9XL' */
static inline void print_tcd_type(const struct isotp_testcase_description *t)
{
	const char *npdu = "CC";

	if (t->mtu == CANFD_MTU)
		npdu = "FD";
	else if (t->mtu == CANXL_MTU)
		npdu = "XL";

	if (t->sdt)
		printf("%X", t->sdt);
	else
		printf("n"); /* native CAN CC/FD */

	printf("%s", npdu);
}

#define MAXTESTLEN 15

#define CRTL_CAN_ID 0x777
#define NO_FC_FF 0x80
#define NO_FC_MF 0x40

/*
 * Flow control test cases (-f option of isotp-client)
 *
 * The PDUs are sent from isotp-server (sender) to isotp-client (receiver)
 * with CAN CC N_PDUs (TX_DL 8), which create the most CFs for a given PDU
 * length. The receiver sets bs/stmin with CAN_ISOTP_RECV_FC, the sender
 * optionally forces its own STmin with CAN_ISOTP_FORCE_TXSTMIN.
 *
 * The control frame of a FC test case has a CAN_DL of 6 with the FC test
 * case number in data[5]. data[0] is the CAN CC test case 0.
 *
 * The length cases 10 .. 13 are 50, 100, 500 and 1000 byte in the FC test
 * cases, so that the length limited test cases (maxlen) send several CFs.
 */

struct isotp_fc_testcase {
	__u8 bs;		/* block size of the receiver */
	__u8 stmin;		/* STmin of the receiver */
	__u32 force_tx_stmin;	/* forced STmin of the sender in ns (0: off) */
	bool reject;		/* reserved STmin: CAN_ISOTP_RECV_FC => EINVAL */
	unsigned int maxlen;	/* max. PDU length for long STmin (0: no limit) */
};

const struct isotp_fc_testcase fctc [] = {
	/* block sizes */
	{ .bs = 0, },
	{ .bs = 1, },
	{ .bs = 2, },
	{ .bs = 7, },
	{ .bs = 8, },
	{ .bs = 15, },
	{ .bs = 16, },
	{ .bs = 255, },
	/* STmin 100 .. 900 us */
	{ .stmin = 0xF1, },
	{ .stmin = 0xF5, },
	{ .stmin = 0xF9, },
	/* STmin in ms */
	{ .stmin = 0x01, },
	{ .stmin = 0x05, .maxlen = 1000, },
	{ .stmin = 0x7F, .maxlen = 100, },
	/* block size and STmin */
	{ .bs = 2, .stmin = 0xF1, },
	{ .bs = 8, .stmin = 0x01, },
	/* forced STmin of the sender overrides the STmin of the receiver */
	{ .bs = 8, .stmin = 0x00, .force_tx_stmin = 2000000, .maxlen = 1000, },
	{ .stmin = 0x0A, .force_tx_stmin = 100000, },
	/* reserved STmin values are rejected by CAN_ISOTP_RECV_FC */
	{ .stmin = 0x80, .reject = true, },
	{ .stmin = 0xF0, .reject = true, },
	{ .stmin = 0xFA, .reject = true, },
	{ .stmin = 0xFF, .reject = true, },
};

#define MAXFCTC (sizeof(fctc) / sizeof((fctc)[0]))
#define FC_TESTCASE 0 /* CAN CC test case for the FC test cases */
