#!/usr/bin/env python3
# -*- coding: utf-8 -*-

''' Mutation implementation. '''

import random
import math
import numpy as np

from utils import settings
from ...plugin_interfaces.operators.mutation import Mutation
from ...components.individual import Individual

class Mutation(Mutation):
    def __init__(self, pm):
        '''
        :param pm: The probability of mutation (usually between 0.001 ~ 0.1)
        :type pm: float in (0.0, 1.0]
        '''
        if pm <= 0.0 or pm > 1.0:
            raise ValueError('Invalid mutation probability')

        self.pm = pm
        self.m_num = settings.MUTATION_NUM
        self.pm_line = settings.PM_LINE
        self.pr_mutate_seq = settings.PR_MUTATE_SEQ
        self.snapshot_energy = 0.5
    
    def addenv_info(self,env):
        self.env = env
        return self

    def cal_pm(self, function_hash,i):
        # return self.pm
        if function_hash not in self.env.tx2influ or self.env.tx2influ[function_hash] ==None:
            return self.pm
        if len(self.env.code_coverage) == self.env.previous_code_coverage_length:
            # pm=self.env.tx2influ[function_hash][i]
            # if pm > self.pm_line:
            #     return 1
            # return pm
            return 1
        else:
            pm=self.env.tx2influ[function_hash][i]
            if pm > self.pm_line:
                return 1
            return pm

    def mutate(self, individual, res):
        for gene in individual.chromosome:
            # TRANSACTION
            function_hash = gene["arguments"][0]
            for element in gene:
                if element == "account" and random.random() <= self.pm:
                    gene["account"] = individual.generator.get_random_account(function_hash)
                elif element == "amount" and random.random() <= self.pm:
                # elif element == "amount" and random.random() <= self.cal_pm(function_hash,0):
                    gene["amount"] = individual.generator.get_random_amount(function_hash)
                elif element == "gaslimit" and random.random() <= self.pm:
                    gene["gaslimit"] = individual.generator.get_random_gaslimit(function_hash)
                else:
                    for argument_index in range(1, len(gene["arguments"])):
                        # if random.random() > self.cal_pm(function_hash,argument_index):
                        if random.random() > self.pm:
                            continue
                        argument_type = individual.generator.interface[function_hash][argument_index - 1]
                        argument = individual.generator.get_random_argument(argument_type,
                                                                            function_hash,
                                                                            argument_index - 1)
                        gene["arguments"][argument_index] = argument

            # BLOCK
            if "timestamp" in gene:
                if random.random() <= self.pm:
                    gene["timestamp"] = individual.generator.get_random_timestamp(function_hash)
            else:
                gene["timestamp"] = individual.generator.get_random_timestamp(function_hash)

            if "blocknumber" in gene:
                if random.random() <= self.pm:
                    gene["blocknumber"] = individual.generator.get_random_blocknumber(function_hash)
            else:
                gene["blocknumber"] = individual.generator.get_random_blocknumber(function_hash)

            # GLOBAL STATE
            if "balance" in gene:
                if random.random() <= self.pm:
                    gene["balance"] = individual.generator.get_random_balance(function_hash)
            else:
                gene["balance"] = individual.generator.get_random_balance(function_hash)

            if "call_return" in gene:
                for address in gene["call_return"]:
                    if random.random() <= self.pm:
                        gene["call_return"][address] = individual.generator.get_random_callresult(function_hash, address)
            else:
                gene["call_return"] = dict()
                address, call_return_value = individual.generator.get_random_callresult_and_address(function_hash)
                if address and address not in gene["call_return"]:
                    gene["call_return"][address] = call_return_value

            if "extcodesize" in gene:
                for address in gene["extcodesize"]:
                    if random.random() <= self.pm:
                        gene["extcodesize"][address] = individual.generator.get_random_extcodesize(function_hash, address)
            else:
                gene["extcodesize"] = dict()
                address, extcodesize_value = individual.generator.get_random_extcodesize_and_address(function_hash)
                if address and address not in gene["extcodesize"]:
                    gene["extcodesize"][address] = extcodesize_value

            if "returndatasize" in gene:
                for address in gene["returndatasize"]:
                    if random.random() <= self.pm:
                        gene["returndatasize"][address] = individual.generator.get_random_returndatasize(function_hash, address)
            else:
                gene["returndatasize"] = dict()
                address, returndatasize_value = individual.generator.get_random_returndatasize_and_address(function_hash)
                if address and address not in gene["returndatasize"]:
                    gene["returndatasize"][address] = returndatasize_value


        if settings.MUTATE_SNAPSHOT_ENABLE and len(self.env.code_coverage) == self.env.previous_code_coverage_length and random.random() > self.snapshot_energy:
            state_names = list(self.env.key_var.keys())
            if len(state_names) > 0:
                state_name, state_value = self.env.select_maxweight_snapshot()
                if state_name:
                    # print(state_name,state_value)
                    individual.set_snapshot_key([state_name,[state_value]])
        individual.solution = individual.decode()
        return individual
    
    def mutate_require(self, individual:Individual, mutate_require_list):
        new_indvs = []
        for i in range(len(mutate_require_list)):
            for ii in range(mutate_require_list[i][1]*2):
                new_indv = individual.clone()
                m_ind = Individual(generator=individual.generator).init(individual.generator.generate_individual_By_mutate_require_list(mutate_require_list[i][2]))
                new_indv.chromosome = new_indv.chromosome[:mutate_require_list[i][0]+1] + self.mutate(m_ind,None).chromosome
                new_indv.update_solution()
                new_indvs.append(new_indv)
        
        return new_indvs
    
    def mutate_require_by_snapshot(self, individual:Individual, mutate_require_list):
        new_indvs = []
        for i in range(len(mutate_require_list)):
            for ii in range(mutate_require_list[i][1]*2):
                m_ind = Individual(generator=individual.generator).init(individual.generator.generate_individual_By_mutate_require_list(mutate_require_list[i][2]),mutate_require_list[i][3])
                # m_ind = self.mutate(m_ind,None)
                m_ind.update_solution()
                new_indvs.append(m_ind)
        
        return new_indvs

    def mutate_fun(self, gene, generator):
        
    
        # TRANSACTION
        function_hash = gene["arguments"][0]
        for element in gene:
            if element == "account" and random.random() <= self.pm:
                gene["account"] = generator.get_random_account(function_hash)
            # elif element == "amount" and random.random() <= 1:
            elif element == "amount" and random.random() <= self.cal_pm(function_hash,0):
            # elif element == "amount" and random.random() <= self.pm:
                gene["amount"] = generator.get_random_amount(function_hash)
            elif element == "gaslimit" and random.random() <= self.pm:
                gene["gaslimit"] = generator.get_random_gaslimit(function_hash)
            else:
                for argument_index in range(1, len(gene["arguments"])):
                    if random.random() > self.cal_pm(function_hash,argument_index):
                    # if random.random() > 1:
                        continue
                    argument_type = generator.interface[function_hash][argument_index - 1]
                    argument = generator.get_random_argument(argument_type,
                                                                        function_hash,
                                                                        argument_index - 1)
                    # argument = generator.get_mutate_argument(argument_type,
                    #                                                     function_hash,
                    #                                                     argument_index - 1, gene["arguments"][argument_index])
                    gene["arguments"][argument_index] = argument

        # BLOCK
        if "timestamp" in gene:
            if random.random() <= self.pm:
                gene["timestamp"] = generator.get_random_timestamp(function_hash)
        else:
            gene["timestamp"] = generator.get_random_timestamp(function_hash)

        if "blocknumber" in gene:
            if random.random() <= self.pm:
                gene["blocknumber"] = generator.get_random_blocknumber(function_hash)
        else:
            gene["blocknumber"] = generator.get_random_blocknumber(function_hash)

        # GLOBAL STATE
        if "balance" in gene:
            if random.random() <= self.pm:
                gene["balance"] = generator.get_random_balance(function_hash)
        else:
            gene["balance"] = generator.get_random_balance(function_hash)

        if "call_return" in gene:
            for address in gene["call_return"]:
                if random.random() <= self.pm:
                    gene["call_return"][address] = generator.get_random_callresult(function_hash, address)
        else:
            gene["call_return"] = dict()
            address, call_return_value = generator.get_random_callresult_and_address(function_hash)
            if address and address not in gene["call_return"]:
                gene["call_return"][address] = call_return_value

        if "extcodesize" in gene:
            for address in gene["extcodesize"]:
                if random.random() <= self.pm:
                    gene["extcodesize"][address] = generator.get_random_extcodesize(function_hash, address)
        else:
            gene["extcodesize"] = dict()
            address, extcodesize_value = generator.get_random_extcodesize_and_address(function_hash)
            if address and address not in gene["extcodesize"]:
                gene["extcodesize"][address] = extcodesize_value

        if "returndatasize" in gene:
            for address in gene["returndatasize"]:
                if random.random() <= self.pm:
                    gene["returndatasize"][address] = generator.get_random_returndatasize(function_hash, address)
        else:
            gene["returndatasize"] = dict()
            address, returndatasize_value = generator.get_random_returndatasize_and_address(function_hash)
            if address and address not in gene["returndatasize"]:
                gene["returndatasize"][address] = returndatasize_value

        return gene

    def mutate_fundis(self, individual, res, off_mutate_history=False, energy=None):
        if off_mutate_history:
            one = individual.clone()
            # two = individual.clone()
            result = []
            pm_back = self.pm
            if energy:
                self.pm = energy[1]
                self.snapshot_energy = max(energy[3], self.snapshot_energy)
            
            one = self.mutate(one, res)
            if energy:
                if random.random() <= energy[0]:
                    one = self.mutate_seq(one)
            one.update_solution()
                
            # two = self.mutate(two, res)
            # if energy:
            #     if random.random() <= energy[0]:
            #         two = self.mutate_seq(two)
            # two.update_solution()

            result.append(one)
            # result.append(two)

            if energy and random.random() < energy[2]:
                append_nums = min(math.floor(energy[2]*3),3)
                for i in range(append_nums): 
                    tmp = individual.clone()
                    tmp = self.mutate(tmp, res)
                    if energy:
                        if random.random() <= energy[0]:
                            tmp = self.mutate_seq(tmp)
                    
                    tmp.update_solution()
                    result.append(tmp)
                    tmp = None
            self.pm = pm_back
            self.snapshot_energy = 0.3
            return result
        
        m_fun_list = self.cal_mutate_schedule_by_vul_w(res)

        newinds = [individual.clone() for i in range(len(m_fun_list))]
        for i in range(len(newinds)):
            newinds[i].chromosome[m_fun_list[i]] = self.mutate_fun(individual.chromosome[m_fun_list[i]], individual.generator)
            newinds[i] = self.mutate_seq(newinds[i])
            newinds[i].update_solution()

        return newinds
    
    def add_tx(self,txlist):
        marklist = []
        add_tx = []
        for gene in txlist:
            writes = self.extract_reads_and_writes(gene["arguments"][0])
            for write in writes:
                if write not in marklist:
                    add_tx.append(write)
                    marklist.append(self.env.example_tx[write]["write"])
            marklist.append(gene)

        return marklist



    def extract_reads_and_writes(self,_function_hash):
        if _function_hash not in self.env.data_dependencies:
            return set()
        reads = self.env.data_dependencies[_function_hash]["read"]
        writes = set()
        for read in reads:
            writes.update(self.env.dep_data['s'+ str(read)]["write"])
        return writes

    def mutate_seq(self, individual):
        txlist = individual.chromosome
        if len(txlist) > len(self.env.funname2hash)*2/3:
            return individual
        # tx = self.add_tx(txlist)
        individual.chromosome= self.add_tx(txlist)
        # individual.update_solution()
        return individual

    def cal_mutate_schedule(self,res):
        m_size = 0
        size = 0
        m_fun_list = []
        #统计有变异的函数
        for i,v in enumerate(res["fun_flag"]):
            if v != 0:
                m_size += 1
                m_fun_list.append(i)
        
        #计算构建变异个体的数量以及设计到的变异函数个数
        if m_size <= self.m_num:
            size = m_size
        else:
            # size = max(self.m_num, math.ceil(math.log2(m_size)+2))
            size = max(self.m_num, m_size)

        if len(res["cri_opc"])>0:
            size = size*2

        # schedule =[[] for i in range(math.pow(2,size))]
        m_fun_list = self.get_sorted_indices(res["fun_dis"], m_fun_list, size)
        return m_fun_list
    
    def cal_mutate_schedule_by_vul_w(self,res):
        # 获取值小于0.995的索引
        m_fun_list = [i for i,v in enumerate(res["vul_w"]) if v < 0.995]
        
        # 如果数量大于5,取最小的5个值的索引
        if len(m_fun_list) > 2:
            # 根据vul_w值对索引进行排序
            m_fun_list = sorted(m_fun_list, key=lambda x: res["vul_w"][x])[:5]

        return m_fun_list
    

    def get_sorted_indices(self, original_list, index_list, n):
        # 根据索引列表取出对应的值
        values = [original_list[i] for i in index_list]
        # 对这些值进行排序，并获取排序后的索引
        sorted_indices = sorted(index_list, key=lambda x: original_list[x])
        # 返回排序后前n个最小值在原列表中的索引
        return sorted_indices[:n]